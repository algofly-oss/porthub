const assert = require("node:assert/strict");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const browser = await launchBrowser();
  try {
    const mobile = process.env.PORTHUB_TEST_PHONE === "1";
    const page = await browser.newPage({viewport:mobile ? {width:402,height:800} : {width:1000,height:760}, hasTouch:mobile});
    const { makeDemoData, handleDemoRequest } = await import("../src/shared/demo/data.mjs");
    const demo = makeDemoData();
    const session = {id:"fixture",hostId:"machine",workspaceId:"project",name:"SSH project"};
    demo.uiState = {terminals:{revision:1,state:{titles:{},recent:{},layout:{
      active:"project", sessionRefs:[session], groups:[{id:"project",ids:["project"],focus:"project",split:false}]
    }}}};
    await page.route("**/api/**", async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      let json;
      if (path === "/api/ssh-hosts") json = {hosts:[{id:"machine",name:"SSH project",hasCredentials:true}],machines:[],groups:[]};
      else if (path === "/api/ssh-sessions") json = {sessions:[session]};
      else {
        try { json = handleDemoRequest(demo,req.method().toLowerCase(),req.url(),req.postDataJSON() || {}); }
        catch { json = {}; }
      }
      await route.fulfill({json:json ?? {}});
    });
    const claimedSizes = [];
    let connections = 0;
    await page.routeWebSocket("**/api/ssh-sessions/*/stream", ws => {
      connections++;
      ws.onMessage(message => {
        if (typeof message !== "string") return;
        const event = JSON.parse(message);
        if (event.type === "resize") claimedSizes.push(event);
        if (["resize", "update_viewport"].includes(event.type)) ws.send(JSON.stringify({...event, type:"size"}));
      });
      ws.send(JSON.stringify({type:"ready",cols:80,rows:24,replay:false,viewportUpdates:true}));
      ws.send(Buffer.from("SSH ready"));
    });
    let contents = 'const MESSAGE: &str = "hello from SSH";\n', revision = "first";
    const writes = [];
    await page.route("**/api/ssh-sessions/fixture/workspace", async route => {
      const body = route.request().postDataJSON();
      let result;
      if (body.op === "root") result = {path:"/project"};
      else if (body.path !== "/project" && body.path !== "/project/network.rs") {
        return route.fulfill({status:400,json:{detail:"No such file"}});
      } else if (body.op === "list") result = {entries:[["network.rs",1]]};
      else if (body.op === "stat") result = {type:body.path === "/project" ? 2 : 1,mtime:1000,ctime:0,size:contents.length};
      else if (body.op === "read") result = {data:Buffer.from(contents).toString("base64"),revision};
      else if (body.op === "save") {
        if (body.revision !== revision) return route.fulfill({status:400,json:{detail:"File changed on the host"}});
        contents = Buffer.from(body.data,"base64").toString();
        writes.push(contents);
        result = {revision:revision = "second"};
      }
      await route.fulfill({json:result});
    });
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto(process.env.PORTHUB_TEST_UI_URL + "/home?view=terminals");
    const open = async () => {
      await page.getByRole("button",{name:/terminal actions$/}).click();
      await page.getByRole("menuitem",{name:"Files",exact:true}).click();
    };
    assert.equal(await page.locator("iframe[title='Terminal file explorer and editor']").count(),0);
    await open();
    const editor = page.frameLocator("iframe[title='Terminal file explorer and editor']");
    const file = editor.getByRole("treeitem", {name:/network\.rs/});
    if (mobile) await file.tap();
    else await file.dblclick();
    const text = editor.locator(".monaco-editor .view-line").filter({hasText:"hello from SSH"}).first();
    await text.click();
    await text.locator('span[class^="mtk"]').nth(1).waitFor();
    const terminal = page.locator("[data-live-terminal]");
    const titlebar = editor.locator(".part.titlebar");
    assert.equal(await titlebar.isVisible(), false, "the embedded title row is hidden");
    const touchDrag = mobile && browser.browserType().name() === "chromium";
    if (!mobile || touchDrag) {
      const sidebar = await editor.locator(".part.sidebar").boundingBox();
      const panel = await editor.locator(".part.panel").boundingBox();
      const before = await terminal.boundingBox();
      if (!mobile) assert(sidebar.x + sidebar.width <= before.x + 2 && sidebar.y + sidebar.height > before.y + before.height - 10,
        "the explorer extends beside the live terminal");
      const sashes = await editor.locator(".monaco-sash.horizontal:not(.disabled)").all();
      let divider;
      for (const sash of sashes) {
        const box = await sash.boundingBox();
        if (box && box.width > panel.width / 2 && Math.abs(box.y + box.height / 2 - panel.y) < 10) divider = box;
      }
      assert(divider, "the terminal has a horizontal resize handle");
      const x = divider.x + divider.width / 2, y = divider.y + divider.height / 2;
      if (touchDrag) {
        const cdp = await page.context().newCDPSession(page);
        await cdp.send("Input.dispatchTouchEvent", {type:"touchStart", touchPoints:[{x,y}]});
        for (let step = 1; step <= 8; step++)
          await cdp.send("Input.dispatchTouchEvent", {type:"touchMove", touchPoints:[{x,y:y - 9 * step}]});
        await cdp.send("Input.dispatchTouchEvent", {type:"touchEnd", touchPoints:[]});
        await cdp.detach();
      } else {
        await page.mouse.move(x, y);
        await page.mouse.down();
        await page.mouse.move(x, y - 70, {steps:8});
        await page.mouse.up();
      }
      await page.waitForFunction(height => document.querySelector("[data-live-terminal]").offsetHeight > height + 50, before.height);
      await text.click();
    }
    if (process.env.PORTHUB_TEST_SCREENSHOT) await page.screenshot({path:process.env.PORTHUB_TEST_SCREENSHOT});
    const modifier = await page.evaluate(() => /Macintosh|iPhone|iPad/.test(navigator.userAgent) ? "Meta" : "Control");
    await page.keyboard.press(modifier + "+a");
    await page.keyboard.insertText("saved from the editor");
    await page.getByRole("button", {name:"Hide files"}).click();
    await open();
    await editor.locator(".view-line").filter({hasText:"saved from the editor"}).first().click();
    const save = page.waitForResponse(r => r.url().endsWith("/workspace") && r.request().postDataJSON()?.op === "save");
    if (mobile) await page.getByRole("button",{name:"Save active file"}).click();
    else await page.keyboard.press(modifier + "+s");
    await save;
    assert(writes.some(value => value.includes("saved from the editor")), "save persisted the editor buffer");
    assert.equal(connections, 1, "hiding and reopening Files preserves the PTY");
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && !demo.uiState.terminals.state.layout.sessionRefs.some(ref => ref.files?.open && ref.files.path === "/project/network.rs"))
      await new Promise(resolve => setTimeout(resolve, 50));
    const settings = demo.uiState.terminals.state.layout.sessionRefs[0].files;
    assert(settings?.open && settings.path === "/project/network.rs", "open file is saved to the account workspace");
    if (!mobile || touchDrag) assert(settings.ratio > 0 && settings.ratio < 1, "resized terminal height is saved");
    const previousHeight = (await terminal.boundingBox()).height;
    const previousClaims = claimedSizes.length;
    await page.reload();
    await editor.locator(".view-line").filter({hasText:"saved from the editor"}).first().waitFor();
    await page.waitForFunction(() => document.querySelector("[data-live-terminal]")?.offsetHeight > 10);
    assert(Math.abs((await terminal.boundingBox()).height - previousHeight) < 12, "restored terminal uses its saved size");
    for (let i = 0; i < 40 && claimedSizes.length === previousClaims; i++) await page.waitForTimeout(50);
    assert(claimedSizes.length > previousClaims, "the restored live terminal claims its actual viewport");
    assert.deepEqual(errors, [], "the workbench runs without uncaught errors");
    console.log("PASS full-height explorer, Rust colors, live terminal sizing, file save and refresh");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
