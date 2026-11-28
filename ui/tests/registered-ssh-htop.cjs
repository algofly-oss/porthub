const assert = require("node:assert/strict");
const { setTimeout: delay } = require("node:timers/promises");
const { chromium } = require("playwright");

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

async function run() {
  const base = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["127.0.0.1", "localhost"].includes(base.hostname));
  const { makeDemoData, handleDemoRequest } = await import(
    "../src/shared/demo/data.mjs"
  );
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROMIUM_EXECUTABLE || "/usr/bin/google-chrome",
  });
  const pty = require("node:child_process").spawn("python3", [
    require("node:path").join(__dirname, "fixtures", "htop-pty.py"),
  ]);
  let flush;
  try {
    const page = await browser.newPage({ serviceWorkers: "block" });
    await page.addInitScript(() => {
      delete Object.getPrototypeOf(navigator).serviceWorker;
    });
    const state = makeDemoData();
    const host = {
      id: "miro",
      name: "Miro",
      host: "miro.test",
      port: 22,
      username: "operator",
      method: "key",
      jumpHosts: [],
    };
    let sequence = 0;
    const session = {
      hostId: host.id,
      name: host.name,
      username: host.username,
    };
    const sessions = [],
      streams = [];
    let current,
      ring = Buffer.alloc(0),
      truncated = false;
    const widths = [];
    let started = false;
    pty.stdout.on("data", (bytes) => {
      ring = Buffer.concat([ring, bytes]).subarray(-1024 * 1024);
      if (current && started) current.send(bytes);
    });
    pty.stderr.on("data", (m) => console.error("PTY", m.toString()));
    await page.routeWebSocket("**/api/ssh-sessions/*/stream", (socket) => {
      streams.push(socket);
      current = socket;
      // A remote PTY may coalesce adjacent SIGWINCH events before htop handles them.
      socket.onMessage((msg) => {
        if (typeof msg !== "string" && !started) {
          started = true;
          socket.send(ring);
        }
        if (typeof msg === "string") {
          const size = JSON.parse(msg);
          widths.push(size);
          clearTimeout(flush);
          flush = setTimeout(
            () => pty.stdin.write(JSON.stringify(size) + "\n"),
            60,
          );
        }
      });
      socket.send(JSON.stringify({ type: "ready", truncated }));
      if (started && ring.length)
        socket.send(truncated ? ring.subarray(-128) : ring);
      socket.onClose(() => {
        if (current === socket) current = null;
      });
    });
    await page.route("**/api/**", async (route) => {
      const req = route.request(),
        path = new URL(req.url()).pathname;
      let json;
      if (path === "/api/ssh-hosts")
        json = { hosts: [host], machines: [], groups: [] };
      else if (path === "/api/ssh-sessions") {
        if (req.method() === "GET") json = { sessions };
        else {
          json = { ...session, id: "session-" + ++sequence };
          sessions.push(json);
        }
      } else {
        try {
          json = handleDemoRequest(
            state,
            req.method().toLowerCase(),
            req.url(),
            req.postDataJSON() || {},
          );
        } catch {
          json = {};
        }
      }
      await route.fulfill({ json: json ?? {} });
    });
    await page.goto(new URL("home?view=terminals", base).href);
    await page
      .getByRole("button", { name: "Connect to Miro", exact: true })
      .click();
    async function waitStreams(count) {
      for (let i = 0; i < 100 && streams.length < count; i++) await delay(50);
      assert.equal(streams.length, count);
    }
    await waitStreams(1);
    const terminal = page.locator(".xterm");
    await terminal.waitFor();
    await delay(350);
    const settled = widths.length;
    await page.keyboard.type("htop");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() =>
      document.querySelector(".xterm-rows")?.innerText.includes("Tasks:"),
    );
    await delay(500);
    const rows = () => terminal.locator(".xterm-rows").innerText();
    assert.equal(
      widths.length,
      settled,
      "starting a new app on an empty shell injected an unnecessary resize",
    );
    console.log("Initial", widths, (await rows()).includes("Help"));
    await page.getByRole("tab", { name: "My machines", exact: true }).click();
    truncated = true;
    await page.reload();
    await waitStreams(2);
    await delay(150);
    assert.equal(
      widths.length,
      settled,
      "a hidden restored pane resized the live PTY",
    );
    await page.getByRole("tab", { name: "Miro", exact: true }).click();
    await page.waitForFunction(
      () => {
        const screen = document.querySelector(".xterm-rows")?.innerText || "";
        return screen.includes("Tasks:") && screen.includes("Help");
      },
      null,
      { timeout: 5000 },
    );
    const originalSize = widths[settled - 1];
    for (
      let i = 0;
      i < 100 &&
      (widths.length < settled + 2 || widths.at(-1).rows !== originalSize.rows);
      i++
    )
      await delay(30);
    assert.deepEqual(
      widths.at(-1),
      originalSize,
      "the final PTY size must match the fitted terminal",
    );
    assert.equal(
      widths.length,
      settled + 2,
      "exactly one repaint cycle is needed",
    );
    await delay(250);
    const restored = await rows();
    console.log("Restored", widths, {
      tasks: restored.includes("Tasks:"),
      help: restored.includes("Help"),
    });
    if (process.env.PORTHUB_TEST_SCREENSHOT_DIR)
      await page.screenshot({
        path: require("node:path").join(
          process.env.PORTHUB_TEST_SCREENSHOT_DIR,
          "htop-replay.png",
        ),
      });
    assert(
      restored.includes("Tasks:") && restored.includes("Help"),
      "htop screen was not reconstructed after partial replay",
    );
  } finally {
    clearTimeout(flush);
    await browser.close();
    pty.stdin.end();
  }
}
