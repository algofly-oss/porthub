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
    const terminal = page.locator(".xterm");
    await terminal.waitFor();
    const prompt = "C:\\Users\\nitin>";
    const send = text => streams[0].send(Buffer.from(text));
    send(Array.from({length: 400}, (_,i)=> "Windows output " + i + "\r\n").join("") + prompt);
    const visibleText = () => terminal.locator(".xterm-rows").innerText();
    for (const [width,height] of [[1440,900],[1512,982],[402,874]]) {
      await page.setViewportSize({width,height});
      await delay(250);
      const geometry = await terminal.evaluate(el => {
        const rows = el.querySelector(".xterm-rows").children;
        const last = rows[rows.length-1].getBoundingClientRect();
        const viewport = el.parentElement.getBoundingClientRect();
        return {last: last.bottom, viewport: viewport.bottom, rows: rows.length};
      });
      console.log(width,height,geometry);
      assert(geometry.last <= geometry.viewport + .5, "last terminal row is clipped");
      assert((await visibleText()).includes(prompt), "bottom prompt is missing");
    }
    await terminal.hover();
    await page.mouse.wheel(0,-500);
    await delay(250);
    const history = await visibleText();
    assert(!history.includes(prompt));
    send("\r\nMore output\r\n" + prompt);
    await delay(220);
    assert.equal(await visibleText(),history,"new output moved a viewer reading history");
    await page.mouse.wheel(0,4000);
    await delay(300);
    assert((await visibleText()).includes(prompt));
    console.log("PASS last row fully visible, live prompt follows, scrollback position retained");
  } finally { await browser.close(); }
}
