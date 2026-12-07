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
    let connections = 0;
    await page.routeWebSocket("**/api/ssh-sessions/*/stream", ws => {
      connections++;
      ws.send(JSON.stringify({type:"ready",cols:80,rows:24,replay:false}));
    });
    let contents = 'message = "hello from SSH"\n', revision = "first";
    const writes = [];
    await page.route("**/api/ssh-sessions/fixture/workspace", async route => {
      const body = route.request().postDataJSON();
      let result;
      if (body.op === "root") result = {path:"/project"};
      else if (body.path !== "/project" && body.path !== "/project/hello.py") {
        return route.fulfill({status:400,json:{detail:"No such file"}});
      } else if (body.op === "list") result = {entries:[["hello.py",1]]};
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
    const file = editor.getByRole("treeitem", {name:/hello\.py/});
    if (mobile) await file.tap();
    else await file.dblclick();
    const text = editor.locator(".monaco-editor .view-line").filter({hasText:"hello from SSH"}).first();
    await text.click();
    await text.locator('span[class^="mtk"]').nth(1).waitFor();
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
    assert.deepEqual(errors, [], "the workbench runs without uncaught errors");
    console.log("PASS Code - OSS Explorer, syntax highlighting, editing and save");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
