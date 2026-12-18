const assert = require("node:assert/strict");
const { launchBrowser } = require("./browser.cjs");
(async () => {
  const base=process.env.PORTHUB_TEST_UI_URL;
  assert(["127.0.0.1","localhost"].includes(new URL(base).hostname));
  const {makeDemoData,handleDemoRequest}=await import("../src/shared/demo/data.mjs");
  const demo=makeDemoData(), records={};
  const hosts=[{id:"host",name:"Luna",hasCredentials:true,username:"tester",host:"luna.test",port:22}];
  let live=[], nextId=0, recovered=0, originalWorkspace=null;
  const streams=[];
  const browser=await launchBrowser();
  const errors=[];
  try {
    async function device(width) {
      const context=await browser.newContext({viewport:{width,height:850},hasTouch:width===402,serviceWorkers:"block"});
      await context.addInitScript(()=>{
        delete Object.getPrototypeOf(navigator).serviceWorker;
        const original=Storage.prototype.setItem;
        window.localWrites=[];
        Storage.prototype.setItem=function(key,value){if(this===localStorage){window.localWrites.push(key);throw Error("Account data must not be written locally");}return original.call(this,key,value);};
      });
      await context.route("**/api/**", async route=>{
        const req=route.request(), path=new URL(req.url()).pathname, method=req.method(), body=req.postDataJSON()||{};
        let json,status=200;
        if(path.startsWith("/api/auth/ui-state/")) {
          const section=path.split("/").pop(), record=records[section]||{revision:0,state:null};
          if(method==="PUT") {
            if(body.revision!==record.revision){status=409;json={detail:"Changed"};}
            else json=records[section]={revision:record.revision+1,state:body.state};
          } else json=record;
        } else if(path==="/api/ssh-hosts") json={hosts,machines:[],groups:[]};
        else if(path==="/api/ssh-sessions") {
          if(method==="POST") {
            json=live.find(s=>s.workspaceId===body.workspaceId);
            if(!originalWorkspace)originalWorkspace=body.workspaceId;
            if(!json){json={id:"connection-"+(++nextId),workspaceId:body.workspaceId,hostId:"host",name:"Luna"};live.push(json);if(body.workspaceId===originalWorkspace)recovered++;}
          } else json={sessions:live};
        } else if(path.endsWith("/tmux")) json={active:true};
        else { try {json=handleDemoRequest(demo,method.toLowerCase(),req.url(),body);}catch{json={};} }
        await route.fulfill({status,json:json??{}});
      });
      await context.routeWebSocket("**/api/ssh-sessions/*/stream", ws=>{streams.push(ws);ws.send(JSON.stringify({type:"ready",cols:80,rows:24,replay:false}));ws.send(Buffer.from("Ready $ "));});
      const page=await context.newPage();page.on("pageerror",e=>errors.push(e.message));
      await page.goto(base+"/home?view=terminals");
      return {context,page};
    }
    const first=await device(1440);
    await first.page.getByRole("button",{name:"Connect to Luna",exact:true}).click();
    await first.page.getByRole("tab",{name:"Luna",exact:true}).waitFor();
    await first.page.waitForFunction(()=>Object.keys(localStorage).every(k=>!k.startsWith("porthub:ssh-")));
    await first.page.getByRole("tab",{name:"Luna",exact:true}).click({button:"right"});
    await first.page.getByRole("menuitem",{name:"Rename",exact:true}).click();
    await first.page.getByRole("dialog").locator("input").fill("Build logs");
    await first.page.getByRole("button",{name:"Save title"}).click();
    await new Promise(resolve=>setTimeout(resolve,500));
    const second=await device(402);
    await second.page.getByRole("tab",{name:"Build logs",exact:true}).waitFor();
    await second.page.getByRole("tab",{name:"Build logs",exact:true}).click();
    await second.page.getByRole("button",{name:/terminal actions/}).click();
    await second.page.getByRole("menuitem",{name:"Rename",exact:true}).click();
    await second.page.getByRole("dialog").locator("input").fill("Shared work");
    await second.page.getByRole("button",{name:"Save title"}).click();
    await first.page.getByRole("tab",{name:"Shared work",exact:true}).waitFor();
    // A generic normal WebSocket close is not proof that the shell exited.
    live=[];
    for(const ws of streams.splice(0))ws.close({code:1000,reason:""});
    await first.page.locator(".xterm-screen").waitFor();
    for(let i=0;i<50&&recovered<2;i++)await new Promise(resolve=>setTimeout(resolve,100));
    assert.equal(recovered,2,"transport close must reconnect without deleting the saved tab");
    await first.page.getByRole("tab",{name:"Shared work",exact:true}).waitFor();
    // Simulate a gateway losing its in-memory SSH connections, retaining Mongo.
    live=[];
    await first.context.close();await second.context.close();
    const fresh=await device(402);
    await fresh.page.getByRole("tab",{name:"Shared work",exact:true}).waitFor();
    await fresh.page.locator(".xterm-screen").waitFor();
    assert.equal(recovered,3,"fresh browser reconnects the same workspace after restart");
    assert.deepEqual(await fresh.page.evaluate(()=>window.localWrites),[]);
    assert.equal(await fresh.page.evaluate(()=>localStorage.length),0);
    assert.equal(records.terminals.state.layout.sessionRefs[0].workspaceId,originalWorkspace);
    await fresh.page.screenshot({path:"/tmp/ph-account-sync-mobile.png"});
    // Hold a replacement shell open long enough to cancel from the existing tab.
    let finishOpen;
    const opening = new Promise(resolve => { finishOpen = resolve; });
    await fresh.page.route("**/api/ssh-sessions", async route => {
      if (route.request().method() !== "POST") return route.fallback();
      await opening;
      await route.fulfill({ json: { id: "late-shell", hostId: "host", workspaceId: originalWorkspace } });
    });
    await fresh.page.route("**/api/ssh-sessions/late-shell", route => route.fulfill({status:204}));
    const reopening = fresh.page.waitForRequest(req => req.method() === "POST" && new URL(req.url()).pathname === "/api/ssh-sessions");
    live = [];
    streams.at(-1).close({code:1011, reason:"Broker restarted"});
    await reopening;
    const tab = fresh.page.getByRole("tab", {name:"Shared work",exact:true});
    assert.equal(await tab.getAttribute("aria-busy"), "true");
    await tab.locator("svg").waitFor();
    await fresh.page.getByText("Reopening SSH session…",{exact:true}).waitFor();
    const header = fresh.page.locator("[data-ssh-header]");
    assert.equal(await header.getByRole("button",{name:/cancel connection/i}).count(),0);
    const gap = await header.evaluate(el => {
      const strip = el.querySelector('[role="tablist"]');
      return el.querySelector('[aria-label="New terminal"]').getBoundingClientRect().left -
        strip.lastElementChild.getBoundingClientRect().right -
        parseFloat(getComputedStyle(strip).columnGap);
    });
    assert(Math.abs(gap) < 1, "New terminal uses the same gap as neighboring tabs");
    await header.getByRole("button",{name:"Close Luna session",exact:true}).click();
    await tab.waitFor({state:"detached"});
    const discarded = fresh.page.waitForRequest(req => req.method() === "DELETE" && req.url().endsWith("/late-shell"));
    finishOpen();
    await discarded;
    assert.equal(await header.getByRole("tab").count(),1);
    assert.deepEqual(errors,[]);
    console.log("PASS desktop/mobile handoff, rename sync, normal-close recovery, fresh-browser restart recovery and no localStorage writes");
  } finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
