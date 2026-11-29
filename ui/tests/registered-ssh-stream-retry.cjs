const assert = require("node:assert/strict");
const { setTimeout: delay } = require("node:timers/promises");
const { chromium } = require("playwright");

run().catch(error => { console.error(error); process.exitCode = 1; });

async function run() {
  const base = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["127.0.0.1", "localhost"].includes(base.hostname));
  const { makeDemoData, handleDemoRequest } = await import("../src/shared/demo/data.mjs");
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROMIUM_EXECUTABLE || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage({ serviceWorkers: "block" });
    await page.addInitScript(() => { delete Object.getPrototypeOf(navigator).serviceWorker; });
    const state = makeDemoData();
    const host = { id: "miro", name: "Miro", host: "miro.test", port: 22, username: "operator", method: "key", jumpHosts: [] };
    let sequence = 0;
    const session = { hostId: host.id, name: host.name, username: host.username };
    const sessions = [], streams = [];
    let sessionRequests = 0;
    await page.routeWebSocket("**/api/ssh-sessions/*/stream", socket => {
      streams.push(socket);
      socket.onMessage(() => {});
      socket.send(JSON.stringify({ type: "ready", truncated: false }));
      socket.send(Buffer.from("Ready $ "));
    });
    await page.route("**/api/**", async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      let json;
      if (path === "/api/ssh-hosts") json = { hosts: [host], machines: [], groups: [] };
      else if (path === "/api/ssh-sessions") {
        sessionRequests++;
        if (req.method() === "GET") json = { sessions };
        else { json = {...session, id: "session-" + ++sequence}; sessions.push(json); }
      } else {
        try { json = handleDemoRequest(state, req.method().toLowerCase(), req.url(), req.postDataJSON() || {}); }
        catch { json = {}; }
      }
      await route.fulfill({ json: json ?? {} });
    });
    await page.goto(new URL("home?view=terminals", base).href);
    await page.getByRole("button", { name: "Connect to Miro", exact: true }).click();
    async function waitStreams(count) {
      for (let i = 0; i < 100 && streams.length < count; i++) await delay(50);
      assert.equal(streams.length, count);
    }
    await waitStreams(1);
    const beforeWheel = sessionRequests;
    streams[0].send(Buffer.from(Array.from({ length: 150 }, (_, i) => "Line " + i).join("\r\n")));
    const terminal = page.locator(".xterm");
    await terminal.hover();
    await page.mouse.wheel(0, -160);
    await delay(150);
    assert.equal(sessionRequests, beforeWheel);
    assert.equal(streams.length, 1);
    await streams[0].close({code: 1011, reason: "Temporary outage"});
    await page.getByText(/Connection interrupted/).waitFor();
    await waitStreams(2);
    await streams[1].close({code: 1011, reason: "Temporary outage"});
    await page.getByRole("button", {name: "Cancel", exact: true}).click();
    await page.getByText("Connection paused.").waitFor();
    await delay(1200);
    assert.equal(streams.length, 2);
    await page.getByRole("button", {name: "Reconnect", exact: true}).click();
    await waitStreams(3);
    await streams[2].close({code: 1008, reason: "Access revoked"});
    await page.getByText("Access revoked").waitFor();
    await delay(1200);
    assert.equal(streams.length, 3);
    sessions.splice(0);
    await page.reload();
    const configure = page.getByRole("button",{name:"Connect to Miro",exact:true});
    await configure.waitFor();
    assert.equal(sequence,1,"Revoked session should not be recreated on reload");
    await configure.click();
    await waitStreams(4);
    sessions.splice(0);
    await streams[3].close({code: 1011, reason: "Gateway restarted"});
    await waitStreams(5);
    assert.equal(sequence, 3);
    assert.match(streams[4].url(), /session-3\/stream$/);
    sessions.splice(0);
    await streams[4].close({code: 1000, reason: "Shell exited"});
    await page.locator(".xterm-helper-textarea").waitFor({state: "detached"});
    await delay(1200);
    assert.equal(streams.length, 5);
    console.log("Terminal stream recovered, cancelled retries, stopped on revocation and closed on normal exit.");
  } finally { await browser.close(); }
}
