const assert = require("node:assert/strict");
const { installMicrophone, feedMicrophone } = require("./keyboard-local-fixture.cjs");
const { launchBrowser, waitForWorkspaceLayout } = require("./browser.cjs");

(async () => {
  const origin = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["127.0.0.1", "localhost"].includes(origin.hostname));
  const { makeDemoData, handleDemoRequest } = await import("../src/shared/demo/data.mjs");
  const demo = makeDemoData();
  const hosts = ["left", "right", "third"].map(id => ({ id, name: id, hasCredentials: true }));
  const sessions = hosts.map(h => ({ id: "live-" + h.id, workspaceId: h.id, hostId: h.id, name: h.name }));
  demo.uiState = { terminals: { revision: 1, state: { titles: {}, recent: {}, layout: {
    active: "left", sessionRefs: hosts.map(h => ({ id: h.id, hostId: h.id, workspaceId: h.id })),
    groups: [
      { id: "left", ids: ["left", "right"], focus: "left", title: "workspace", split: true, axis: "column" },
      { id: "third", ids: ["third"], focus: "third", split: false },
    ],
  } } } };
  const browser = await launchBrowser();
  try {
    const context = await browser.newContext({viewport:{width:1280,height:850},serviceWorkers:"block"});
    const page = await context.newPage();
    await page.addInitScript(()=>{ delete Object.getPrototypeOf(navigator).serviceWorker; });
    await installMicrophone(page.context());
    let releaseSpeech, beganSpeech;
    const inFlight = new Promise(resolve => beganSpeech = resolve);
    const queuedSpeech = new Promise(resolve => releaseSpeech = resolve);
    let segments = 0;
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/api/**", async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      let json;
      if (path === "/api/keyboard/speech") {
        json = {settings:{model:"fixture",enabled:true},models:[{id:"fixture",languages:["en"],installed:true}]};
      } else if (path === "/api/keyboard/speech/transcribe") {
        if (++segments === 2) {beganSpeech();await queuedSpeech;}
        json = {text:["echo hello...\r\n","previous…","left... tail...","third only","right only"][segments-1]};
      } else if (path === "/api/ssh-hosts") json = {hosts,machines:[],groups:[]};
      else if (path === "/api/ssh-sessions" && req.method() === "POST") {
        const {hostId, workspaceId} = req.postDataJSON();
        json = { id:"created", hostId, workspaceId };
        sessions.push(json);
      } else if (path === "/api/ssh-sessions") json = {sessions};
      else {
        try { json = handleDemoRequest(demo,req.method().toLowerCase(),req.url(),req.postDataJSON() || {}); }
        catch { json = {}; }
      }
      await route.fulfill({json:json ?? {}});
    });
    let opened = 0;
    const inputs = new Map(), sockets = new Map();
    await page.routeWebSocket("**/api/ssh-sessions/*/stream", ws => {
      opened++;
      const id = new URL(ws.url()).pathname.split("/").at(-2);
      const chunks = [];
      inputs.set(id, chunks);
      sockets.set(id, ws);
      ws.onMessage(data => { if (Buffer.isBuffer(data)) chunks.push(data.toString()); });
      ws.send(JSON.stringify({type:"ready",cols:80,rows:24,replay:false}));
    });
    await page.goto(new URL("/home?view=terminals", origin).href);
    const pane = name => page.getByRole("region",{name:name + " terminal",exact:true});
    const box = name => pane(name).boundingBox();
    function sameBox(actual, expected) {
      for (const key of ["x", "y", "width", "height"])
        assert(Math.abs(actual[key] - expected[key]) < 1, key + " differs by at least a pixel");
    }
    const separator = direction => page.locator('[role="separator"][aria-label^="Resize "][aria-orientation="' + direction + '"]');
    await separator("horizontal").waitFor();
    const terminalInput = name => pane(name).locator(".xterm-helper-textarea");
    const broadcast = name => pane(name).getByRole("button", {name:"Broadcast input"});
    async function checkBytes(left, right, third = "") {
      const until = Date.now() + 3000;
      const received = id => inputs.get("live-" + id)?.join("");
      while (Date.now() < until && (received("left") !== left || received("right") !== right || received("third") !== third))
        await page.waitForTimeout(20);
      assert.deepEqual([received("left"), received("right"), received("third")], [left, right, third]);
    }
    const border = region => region.evaluate(el => getComputedStyle(el).borderTopStyle);
    const borderColor = region => region.evaluate(el => getComputedStyle(el).borderTopColor);
    await terminalInput("left").press("a");
    await checkBytes("a", "");
    assert.equal(await border(pane("right")), "solid");
    assert.notEqual(await borderColor(pane("left")), await borderColor(pane("right")));
    await page.getByLabel("Drag left pane").hover();
    await broadcast("left").click();
    await terminalInput("left").press("b");
    await checkBytes("ab", "b");
    assert.equal(await border(pane("right")), "dotted");
    await pane("right").locator(".xterm-screen").click();
    await terminalInput("right").press("c");
    await checkBytes("abc","bc");
    assert.equal(await border(pane("left")), "dotted");
    assert.equal(await border(pane("right")), "solid");
    sockets.get("live-right").send(Buffer.from("\x1b[5n"));
    await checkBytes("abc","bc\x1b[0n");
    await page.getByLabel("Drag right pane").hover();
    await broadcast("right").click();
    await terminalInput("right").press("d");
    await checkBytes("abc","bc\x1b[0nd");
    assert.equal(await border(pane("left")), "solid");
    const header = page.locator("[data-ssh-header]");
    const actions = page.getByRole("button",{name:/terminal actions$/});
    const mic = page.getByRole("menuitem",{name:"Dictate into terminal",exact:true});
    assert.equal(await header.getByLabel("Dictate into terminal").count(),0);
    const actionsBox = await actions.boundingBox();
    const terminalGlyph = await actions.locator("svg").evaluate(el=>el.innerHTML);
    const stop = page.getByRole("button",{name:"Stop terminal dictation",exact:true});
    await terminalInput("left").press("f");
    await page.getByLabel("Drag left pane").hover();
    await broadcast("left").click();
    const before = await box("left");
    await actions.click();
    await mic.click();
    await stop.waitFor();
    sameBox(await box("left"),before);
    sameBox(await stop.boundingBox(),actionsBox);
    await terminalInput("left").press("g");
    await feedMicrophone(page,.08);
    await feedMicrophone(page,0);
    await stop.click();
    await actions.waitFor();
    await checkBytes("abcfgecho hello","bc\x1b[0ndg");
    await page.getByLabel("Drag left pane").hover();
    await broadcast("left").click();
    await actions.click();
    await mic.focus();
    await page.keyboard.press("Space");
    await stop.waitFor();
    await feedMicrophone(page,.08);
    await feedMicrophone(page,0);
    await inFlight;
    const listening = async () => {
      await stop.waitFor();
      assert.equal(await page.evaluate(()=>window.fixtureMicrophoneRequests),2);
      assert.equal(await stop.locator("svg").evaluate(el=>el.innerHTML),terminalGlyph);
      assert.equal(await stop.locator("svg").evaluate(el=>el.classList.contains("text-red-500")),true);
    };
    // Headless engines may leave every page visible. In that case explicitly
    // dispatch the same hidden/visible transition as a real browser tab.
    if (browser.browserType().name() === "chromium") {
      // Playwright keeps background pages focused by default.
      const cdp = await context.newCDPSession(page);
      await cdp.send("Emulation.setFocusEmulationEnabled", {enabled:false});
    }
    const [other] = await Promise.all([
      page.waitForEvent("popup"),
      page.evaluate(()=>{window.open("about:blank", "_blank");}),
    ]);
    await other.bringToFront();
    const simulated = await page.evaluate(() => {
      if (document.hidden) return false;
      Object.defineProperty(document,"hidden",{configurable:true,value:true});
      document.dispatchEvent(new Event("visibilitychange"));
      return true;
    });
    await feedMicrophone(page,.08);
    await page.bringToFront();
    if (simulated) await page.evaluate(()=>{
      delete document.hidden;
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await other.close();
    await listening();
    await page.getByRole("tab",{name:"third",exact:true}).click();
    await pane("third").waitFor();
    await listening();
    await feedMicrophone(page,.08);
    await feedMicrophone(page,0);
    releaseSpeech();
    await checkBytes("abcfgecho helloprevious left tail","bc\x1b[0ndg","third only");
    await page.getByRole("tab",{name:"workspace",exact:true}).click();
    await pane("left").waitFor();
    await pane("right").locator(".xterm-screen").click();
    await listening();
    await feedMicrophone(page,.08);
    await stop.click();
    await actions.waitFor();
    await checkBytes("abcfgecho helloprevious left tail","bc\x1b[0ndgright only","third only");
    assert.equal(segments,5);
    console.log("PASS one mic across browser tabs, red active tab icon, pending audio pinned to original pane, new audio follows focus");
    await pane("left").locator(".xterm-screen").click();
    console.log("PASS split group broadcast, focus handoff, terminal replies, receiver borders and toggle off");
    const fontSize = name => pane(name).locator(".xterm-rows").evaluate(el => getComputedStyle(el).fontSize);
    const fontTools = name => pane(name).locator("[data-terminal-surface]").getByRole("group", { name: "Terminal font size" });
    async function hoverFontTools(region) {
      const surface = region.locator("[data-terminal-surface]");
      const tools = surface.getByRole("group", { name: "Terminal font size" });
      const grid = surface.locator(".xterm-screen");
      const before = await grid.boundingBox();
      const bounds = await surface.boundingBox();
      const corner = await tools.boundingBox();
      assert(corner.x > bounds.x + bounds.width / 2 && corner.x + corner.width <= bounds.x + bounds.width);
      assert(corner.y >= bounds.y && corner.y - bounds.y < 16);
      await page.mouse.move(corner.x + 4, corner.y + 4);
      assert.equal(await tools.evaluate(el => getComputedStyle(el).opacity), "1");
      sameBox(await grid.boundingBox(), before);
      return tools;
    }
    await page.mouse.move(0, 0);
    const hasHover = await page.evaluate(() => matchMedia("(hover: hover)").matches);
    const paneActions = page.getByLabel("Move right to separate tab").locator("..");
    if (hasHover) {
      assert.equal(await fontTools("right").evaluate(el => getComputedStyle(el).opacity), "0");
      assert.equal(await paneActions.evaluate(el => getComputedStyle(el).opacity), "0");
      assert.equal(await paneActions.evaluate(el => getComputedStyle(el).pointerEvents), "none");
      await page.getByLabel("Rename right pane").focus();
      assert.equal(await paneActions.evaluate(el => getComputedStyle(el).opacity), "1");
      await page.getByLabel("Rename right pane").evaluate(el => el.blur());
    }
    await page.getByLabel("Drag right pane").hover();
    assert.equal(await fontTools("right").evaluate(el => getComputedStyle(el).opacity), "0");
    await hoverFontTools(pane("right"));
    assert.equal(await fontTools("left").evaluate(el => getComputedStyle(el).opacity), "0");
    await fontTools("right").getByLabel("Increase font size").click();
    assert.equal(await fontSize("right"), "15px");
    assert.equal(await fontSize("left"), "14px");
    const saveLabel = "Save font size for new terminals";
    const savedDefault = page.waitForResponse(r => r.url().endsWith("/ui-state/terminals") &&
      r.request().method() === "PUT" && r.request().postDataJSON()?.state.layout.newTerminalFontSize === 15);
    await fontTools("right").getByRole("button", {name:saveLabel}).click();
    await savedDefault;
    assert.equal(await fontSize("left"), "14px");
    const first = await box("left");
    await page.getByLabel("Drag right pane").dragTo(pane("left"), {
      targetPosition:{x:first.width - 12,y:first.height / 2},
    });
    await separator("vertical").waitFor();
    const left = await box("left"), right = await box("right");
    assert(right.x > left.x && right.y === left.y && right.height === left.height);
    await page.getByRole("tab",{name:"third",exact:true}).dragTo(pane("right"), {
      targetPosition:{x:right.width / 2,y:right.height - 12},
    });
    await separator("horizontal").waitFor();
    sameBox(await box("left"),left);
    const upper = await box("right"), lower = await box("third");
    assert.equal(lower.x,upper.x);
    assert.equal(lower.width,upper.width);
    assert(lower.y > upper.y && lower.height < left.height);
    assert.equal(opened,3,"Docking must keep all terminal streams mounted");
    await page.getByLabel("Drag third pane").hover();
    await page.getByLabel("Rename third pane").click();
    const renameDialog = page.getByRole("dialog", {name:"Rename pane"});
    await renameDialog.getByRole("textbox").fill("GPU monitor");
    await renameDialog.getByRole("button", {name:"Save title"}).click();
    await page.getByLabel("Drag GPU monitor pane").waitFor();
    assert.equal(await page.getByRole("tab", {name:"workspace", exact:true}).count(), 1);
    await separator("horizontal").press("ArrowDown");
    const resized = await box("right");
    assert(resized.height > upper.height);
    sameBox(await box("left"),left);
    const saved = page.waitForResponse(r => r.url().endsWith("/ui-state/terminals") && r.request().method() === "PUT");
    await separator("horizontal").press("ArrowDown");
    await saved;
    const beforeReload = await box("right");
    await page.reload();
    await separator("horizontal").waitFor();
    await waitForWorkspaceLayout(page);
    sameBox(await box("right"),beforeReload);
    sameBox(await box("left"),left);
    assert.equal(await fontSize("right"), "15px");
    assert.equal(await fontSize("left"), "14px");
    await page.setViewportSize({width:402,height:850});
    await page.getByRole("button",{name:"left",exact:true}).click();
    assert(await pane("left").isVisible());
    assert.equal(await page.locator("[data-ssh-pane]:visible").count(),1);
    async function checkMobileFontMenu(name) {
      assert.equal(await page.getByRole("group", {name:"Terminal font size"}).count(), 0);
      await page.getByRole("button", {name:/terminal actions$/}).click();
      const menu = page.getByRole("menu", {name:"Tab actions"});
      await menu.getByRole("menuitem", {name:"Increase font size"}).click();
      assert.equal(await fontSize(name), "15px");
      await menu.getByText("15 px", {exact:true}).waitFor();
      await menu.getByRole("menuitem", {name:"Decrease font size"}).click();
      assert.equal(await fontSize(name), "14px");
      assert.equal(await menu.getByRole("menuitem", {name:"Reset font size"}).isDisabled(), true);
      assert.equal(await menu.getByRole("menuitem", {name:saveLabel}).isEnabled(), true);
      await menu.press("Escape");
      await menu.waitFor({state:"hidden"});
    }
    await checkMobileFontMenu("left");
    await page.setViewportSize({width:1280,height:850});
    await page.getByLabel("Drag GPU monitor pane").hover();
    await page.getByLabel("Move GPU monitor to separate tab").click();
    await page.getByRole("tab", {name:"GPU monitor", exact:true}).waitFor();
    await page.setViewportSize({width:402,height:850});
    await checkMobileFontMenu("GPU monitor");
    await page.setViewportSize({width:1280,height:850});
    assert.equal(await page.locator("[data-ssh-header]").getByLabel("Increase font size").count(), 0);
    const singleTools = await hoverFontTools(pane("GPU monitor"));
    await singleTools.getByLabel("Decrease font size").click();
    assert.equal(await fontSize("GPU monitor"), "13px");
    await singleTools.getByLabel("Reset font size").click();
    assert.equal(await fontSize("GPU monitor"), "14px");
    await page.getByRole("tab",{name:"workspace",exact:true}).click();
    sameBox(await box("right"),right);
    const third = page.getByRole("tab", { name:"GPU monitor", exact:true });
    await third.click();
    await third.click({button:"right"});
    await page.getByRole("menuitem", { name:"Duplicate", exact:true }).click();
    const created = page.locator('[data-ssh-pane="created"] .xterm-rows');
    assert.equal(await created.evaluate(el => getComputedStyle(el).fontSize), "15px");
    const createdTools = await hoverFontTools(page.locator('[data-ssh-pane="created"]'));
    await createdTools.getByLabel("Reset font size").click();
    assert.equal(await created.evaluate(el => getComputedStyle(el).fontSize), "14px");
    assert.equal(demo.uiState.terminals.state.layout.newTerminalFontSize, 15);
    const savedOriginal = page.waitForResponse(r => r.url().endsWith("/ui-state/terminals") &&
      r.request().method() === "PUT" && r.request().postDataJSON()?.state.layout.newTerminalFontSize == null);
    await createdTools.getByRole("button", {name:saveLabel}).click();
    await savedOriginal;
    if (browser.browserType().name() === "chromium") {
      const touch = await page.context().newCDPSession(page);
      await page.getByRole("tab", {name:"workspace", exact:true}).click();
      await touch.send("Emulation.setTouchEmulationEnabled", {enabled:true});
      const handle = await page.getByLabel("Drag right pane").boundingBox();
      const start = { x: handle.x + 20, y: handle.y + handle.height / 2 };
      const end = { x: left.x + left.width / 2, y: left.y + left.height - 12 };
      await touch.send("Input.dispatchTouchEvent", {type:"touchStart", touchPoints:[start]});
      await touch.send("Input.dispatchTouchEvent", {type:"touchMove", touchPoints:[end]});
      await touch.send("Input.dispatchTouchEvent", {type:"touchEnd", touchPoints:[]});
      await separator("horizontal").waitFor();
      const top = await box("left"), bottom = await box("right");
      assert(bottom.y > top.y && bottom.x === top.x && bottom.width === top.width);
      await touch.send("Emulation.setTouchEmulationEnabled", {enabled:false});
      await touch.detach();
    }
    console.log("PASS independent reset and account default for new terminals after refresh");
    assert.deepEqual(errors,[]);
    console.log("PASS pane edge docking, nested split, divider resize, persistence, mobile focus and detach");
  } finally { await browser.close(); }
})().catch(e => {console.error(e);process.exitCode=1;});
