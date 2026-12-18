const assert = require("node:assert/strict");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const browser = await launchBrowser();
  try {
    const mobile = process.env.PORTHUB_TEST_PHONE === "1";
    const page = await browser.newPage({serviceWorkers:"block",viewport:mobile ? {width:402,height:800} : {width:1000,height:760}, hasTouch:mobile});
    // Keep the exported PWA from taking over Playwright’s mocked API routes.
    await page.addInitScript(() => { delete Object.getPrototypeOf(navigator).serviceWorker; });
    const { makeDemoData, handleDemoRequest } = await import("../src/shared/demo/data.mjs");
    const demo = makeDemoData();
    const session = {id:"fixture",hostId:"machine",workspaceId:"project",name:"SSH project"};
    const sessions = [session];
    const uploaded = [];
    let finishListing;
    let failRoot = true;
    const firstListing = new Promise(resolve => { finishListing = resolve; });
    demo.uiState = {terminals:{revision:1,state:{titles:{},recent:{},layout:{
      active:"project", sessionRefs:[session], groups:[{id:"project",ids:["project"],focus:"project",split:false}]
    }}}};
    await page.route("**/api/**", async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      let json;
      if (path === "/api/ssh-hosts") json = {hosts:[{id:"machine",name:"SSH project",hasCredentials:true}],machines:[],groups:[]};
      else if (path === "/api/ssh-sessions" && req.method() === "POST") {
        const body = req.postDataJSON();
        assert.equal(body.hostId, session.hostId);
        json = {...session, id:"second", workspaceId:body.workspaceId};
        sessions.push(json);
      } else if (path === "/api/ssh-sessions") json = {sessions};
      else if (path === "/api/ssh-sessions/fixture/files") {
        const action = new URL(req.url()).searchParams.get("action");
        if (action === "begin") {
          uploaded.push(req.postDataJSON());
          json = {id:"job",chunkSize:128,parallel:4,directory:uploaded.at(-1).directory};
        } else json = action === "finish" ? {path:"/project/media/image.png"} : {accepted:true};
      }
      else {
        try { json = handleDemoRequest(demo,req.method().toLowerCase(),req.url(),req.postDataJSON() || {}); }
        catch { json = {}; }
      }
      await route.fulfill({json:json ?? {}});
    });
    const claimedSizes = [], input = [];
    let connections = 0;
    await page.routeWebSocket("**/api/ssh-sessions/*/stream", ws => {
      connections++;
      ws.onMessage(message => {
        if (typeof message !== "string") {
          input.push({id: new URL(ws.url()).pathname.split("/").at(-2), text: Buffer.from(message).toString()});
          return;
        }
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
      if (body.op === "root" && failRoot) {
        failRoot = false;
        return route.fulfill({status:503,json:{detail:"SSH connection is starting"}});
      }
      if (body.op === "root") result = {path:"/project"};
      else if (body.path !== "/project" && !["/project/network.rs","/project/media"].includes(body.path)) {
        return route.fulfill({status:400,json:{detail:"No such file"}});
      } else if (body.op === "list") {
        await firstListing;
        result = {entries:body.path === "/project" ? [["network.rs",1],["media",2]] : []};
      }
      else if (body.op === "stat") result = {type:body.path === "/project/network.rs" ? 1 : 2,mtime:1000,ctime:0,size:contents.length};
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
    await editor.getByRole("alert").filter({hasText:"SSH connection is starting"}).waitFor();
    await editor.getByRole("button", {name:"Retry", exact:true}).click();
    await editor.getByRole("status").filter({hasText:"Loading files"}).waitFor();
    assert.equal(await editor.locator("html").getAttribute("data-theme"),
      await page.locator("html").evaluate(el => el.classList.contains("dark") ? "dark" : "light"));
    assert.equal(await editor.getByRole("treeitem").count(), 0, "the pending SSH directory does not look empty or broken");
    finishListing();
    const file = editor.getByRole("treeitem", {name:/network\.rs/});
    await file.waitFor();
    const dark = await page.locator("html").evaluate(el => el.classList.contains("dark"));
    await editor.locator(dark ? ".monaco-workbench.vs-dark" : ".monaco-workbench.vs").waitFor();
    const terminalSurface = page.locator('[data-terminal-surface]').first();
    const originalBackground = await terminalSurface.evaluate(el => el.style.background);
    const streamCount = connections;
    await page.getByRole("button",{name:/terminal actions$/}).focus();
    await page.keyboard.press("Control+j");
    await editor.locator(dark ? ".monaco-workbench.vs" : ".monaco-workbench.vs-dark").waitFor();
    assert.notEqual(await terminalSurface.evaluate(el => el.style.background), originalBackground);
    assert.equal(connections, streamCount, "theme switching keeps the SSH stream connected");
    await file.waitFor();
    const filesArea = page.getByRole("region", {name:"Terminal files"});
    assert.equal((await filesArea.locator("iframe").boundingBox()).y, (await filesArea.boundingBox()).y, "the editor starts directly below the workspace tabs");
    async function editorAction(name) {
      await page.getByRole("button",{name:/terminal actions$/}).click();
      await page.getByRole("menuitem",{name,exact:true}).click();
    }
    await page.waitForFunction(() => {
      const doc = document.querySelector("iframe[title]").contentDocument;
      const label = doc.querySelector(".rust-lang-file-icon, .rs-ext-file-icon");
      return label && doc.defaultView.getComputedStyle(label, "::before").backgroundImage.includes("rust");
    });
    const folder = editor.getByRole("treeitem",{name:/media/});
    await folder.evaluate(row => {
      const transfer = new DataTransfer();
      transfer.items.add(new File(["image contents"], "image.png", {type:"image/png"}));
      row.querySelector(".label-name").dispatchEvent(new DragEvent("drop",{bubbles:true,cancelable:true,dataTransfer:transfer}));
    });
    await page.getByText("Upload complete",{exact:true}).waitFor();
    assert.deepEqual(uploaded,[{name:"image.png",size:14,directory:"/project/media",explorer:true}]);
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
    await editorAction("Hide files");
    await open();
    await editor.locator(".view-line").filter({hasText:"saved from the editor"}).first().click();
    const save = page.waitForResponse(r => r.url().endsWith("/workspace") && r.request().postDataJSON()?.op === "save");
    if (mobile) await editorAction("Save active file");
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
    if (!mobile) {
      const maximize = editor.locator(".part.panel .codicon-panel-maximize");
      await maximize.click({timeout:4000});
      const row = await file.boundingBox();
      await file.click({button:"right",position:{x:row.width - 12,y:row.height / 2}});
      const menu = editor.locator(".context-view .monaco-menu").first();
      await menu.waitFor({timeout:4000});
      const box = await menu.boundingBox();
      const pane = await terminal.boundingBox();
      const x = Math.max(box.x, pane.x) + 8, y = Math.max(box.y, pane.y) + 8;
      assert(x < box.x + box.width && y < box.y + box.height, JSON.stringify({box,pane}));
      await page.waitForFunction(({x,y}) => document.elementFromPoint(x,y)?.tagName === "IFRAME", {x,y}, {timeout:3000});
      await page.keyboard.press("Escape");
      await menu.waitFor({state:"hidden"});
      await page.waitForFunction(({x,y}) => document.elementFromPoint(x,y)?.closest("[data-live-terminal]"), {x,y});
      await maximize.click();
    }
    const original = page.locator('[data-ssh-pane="fixture"]');
    await editor.getByRole("button",{name:"New terminal on this machine",exact:false}).click();
    await original.locator('[data-terminal-session="second"]').waitFor();
    assert.equal(await page.locator('[data-tab-slot="second"]').count(), 0, "panel shells stay out of the terminal manager");
    assert.equal(await original.locator('[data-terminal-session="fixture"]').isVisible(), false);
    const shellTabs = editor.getByRole("group", {name:"Terminal sessions"});
    const firstShell = shellTabs.locator('[data-shell-id="fixture"]');
    const secondShell = shellTabs.locator('[data-shell-id="second"]');
    await secondShell.waitFor();
    assert.equal(await secondShell.getAttribute("aria-pressed"), "true");
    await firstShell.click();
    await original.locator('[data-terminal-session="fixture"]').waitFor();
    await secondShell.click();
    await original.locator('[data-terminal-session="second"]').waitFor();
    await editor.locator(".view-line").filter({hasText:"saved from the editor"}).first().waitFor();
    await original.locator('[data-terminal-session="second"] textarea').focus();
    await page.keyboard.type("x");
    await page.waitForTimeout(100);
    assert.deepEqual(input.filter(frame => frame.text === "x").map(frame => frame.id), ["second"]);
    const secondKey = sessions.find(s => s.id === "second").workspaceId;
    for (let i = 0; i < 100 && !demo.uiState.terminals.state.layout.sessionRefs.some(s => s.files?.shell === secondKey); i++)
      await page.waitForTimeout(50);
    sessions.push({...session, id:"z-standalone", workspaceId:"independent"});
    await page.reload();
    await original.locator('[data-terminal-session="second"]').waitFor();
    assert.equal(await page.locator('[data-tab-slot="second"]').count(), 0, "panel shells stay out of the terminal manager");
    await editor.locator(".view-line").filter({hasText:"saved from the editor"}).first().waitFor();
    const count = connections;
    await editor.getByRole("button",{name:"Switch terminal",exact:false}).click();
    assert.equal(await editor.getByRole("option").count(), 2, "the panel only lists its own shells");
    await editor.getByRole("option",{name:/SSH project \(1\)/}).click();
    await original.locator('[data-terminal-session="fixture"]').waitFor();
    assert.equal(connections, count, "switching shells preserves their streams");
    if (!mobile && browser.browserType().name() === "chromium") {
      const tab = page.locator('[data-ssh-group="z-standalone"]');
      const start = await tab.boundingBox(), dest = await page.locator('iframe[title]').boundingBox();
      await page.mouse.move(start.x + start.width/2, start.y + start.height/2);
      await page.mouse.down();
      const x = dest.x + dest.width - 25, y = dest.y + dest.height/3;
      await page.mouse.move(x,y,{steps:20});
      await page.mouse.move(x-1,y);
      await page.locator('[data-drop-side="right"]').waitFor();
      await page.mouse.up();
      await page.getByRole("separator",{name:/Resize/}).waitFor();
    }
    assert.deepEqual(errors, [], "the workbench runs without uncaught errors");
    console.log("PASS explorer loading and retry, live theme switching, icons, folder upload, shell creation and switching, file save and refresh");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
