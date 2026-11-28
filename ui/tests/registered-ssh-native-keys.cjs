const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { chromium } = require("playwright");

// The X server must be ours: native events can also reach Chrome's address bar.
if (!process.env.PORTHUB_NATIVE_KEY_DISPLAY) {
  execFileSync("xvfb-run", ["-a", process.execPath, __filename], {
    stdio: "inherit",
    env: { ...process.env, PORTHUB_NATIVE_KEY_DISPLAY: "1" },
  });
} else {
  run().catch(error => { console.error(error); process.exitCode = 1; });
}

async function run() {
  const base = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["127.0.0.1", "localhost"].includes(base.hostname));
  const { makeDemoData, handleDemoRequest } = await import("../src/shared/demo/data.mjs");
  const browser = await chromium.launch({
    headless: false,
    executablePath: process.env.CHROMIUM_EXECUTABLE || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage({ serviceWorkers: "block" });
    await page.addInitScript(() => { delete Object.getPrototypeOf(navigator).serviceWorker; });
    const state = makeDemoData();
    const host = { id: "miro", name: "Miro", host: "miro.test", port: 22, username: "operator", method: "key", jumpHosts: [] };
    const session = { id: "session-native", hostId: host.id, name: host.name, username: host.username };
    const sessions = [], frames = [];
    await page.routeWebSocket("**/api/ssh-sessions/*/stream", socket => {
      socket.onMessage(message => { if (Buffer.isBuffer(message)) frames.push(message); });
      socket.send(JSON.stringify({ type: "ready", truncated: false }));
      socket.send(Buffer.from("Ready $ "));
    });
    await page.route("**/api/**", async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      let json;
      if (path === "/api/ssh-hosts") json = { hosts: [host], machines: [], groups: [] };
      else if (path === "/api/ssh-sessions") {
        if (req.method() === "GET") json = { sessions };
        else { sessions.push(session); json = session; }
      } else {
        try { json = handleDemoRequest(state, req.method().toLowerCase(), req.url(), req.postDataJSON() || {}); }
        catch { json = {}; }
      }
      await route.fulfill({ json: json ?? {} });
    });
    await page.goto(new URL("home?view=terminals", base).href);
    await page.getByRole("button", { name: "Connect to Miro", exact: true }).click();
    const input = page.locator(".xterm-helper-textarea");
    await input.focus();
    const key = chord => execFileSync("xdotool", ["key", "--clearmodifiers", chord]);
    key("ctrl+l");
    key("a");
    await page.waitForFunction(() => document.hasFocus() && document.activeElement.classList.contains("xterm-helper-textarea"));
    for (let i = 0; i < 50 && frames.length < 2; i++) await new Promise(resolve => setTimeout(resolve, 20));
    assert.deepEqual(frames.map(f => [...f]), [[12], [97]]);
    key("super+l");
    await page.evaluate(() => {
      const button = document.createElement("button");
      document.body.append(button);
      button.focus();
    });
    key("ctrl+l");
    key("ctrl+c");
    const copied = execFileSync("timeout", ["2", "xclip", "-selection", "clipboard", "-o"], { encoding: "utf8" });
    assert.equal(new URL(copied).origin, base.origin);
    assert.equal(Buffer.concat(frames).filter(byte => byte === 12).length, 1);
    console.log("Native Ctrl+L delivered one form feed, retained terminal focus, and selected the address bar outside the terminal. Meta+L emitted no form feed.");
  } finally { await browser.close(); }
}
