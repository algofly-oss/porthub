const assert = require("node:assert/strict");
const path = require("node:path");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const base = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["127.0.0.1", "localhost"].includes(base.hostname));
  const { makeDemoData, handleDemoRequest } = await import("../src/shared/demo/data.mjs");
  const browser = await launchBrowser();
  try {
    for (const width of [1440, 768, 402]) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, serviceWorkers: "block" });
      const page = await context.newPage();
      page.setDefaultTimeout(15000);
      const demo = makeDemoData();
      const hosts = ["luna", "deep", "condor"].map(id => ({ id, name: id, host: id + ".test", username: "tester", port: 22 }));
      const sessions = hosts.map(h => ({ id: h.id, hostId: h.id, name: h.name }));
      let record = { revision: 0, state: { layout: { groups: hosts.map(h => ({ id: h.id, ids: [h.id], focus: h.id })), active: "condor", sessionRefs: sessions }, titles: {}, recent: {} } };
      await page.route("**/api/**", async route => {
        const req = route.request(), url = new URL(req.url());
        let json;
        if (url.pathname === "/api/ssh-hosts") json = { hosts, machines: [], groups: [] };
        else if (url.pathname === "/api/ssh-sessions") json = { sessions };
        else if (url.pathname === "/api/auth/ui-state/terminals") {
          if (req.method() === "PUT") record = { revision: record.revision + 1, state: req.postDataJSON().state };
          json = record;
        } else {
          try { json = handleDemoRequest(demo, req.method().toLowerCase(), req.url(), req.postDataJSON() || {}); }
          catch { json = {}; }
        }
        await route.fulfill({ json: json ?? {} });
      });
      await page.routeWebSocket("**/api/ssh-sessions/*/stream", ws => {
        ws.send(JSON.stringify({ type: "ready", cols: 80, rows: 24, replay: false }));
        ws.send(Buffer.from("Ready $ "));
      });
      await page.goto(new URL("home?view=terminals", base).href);
      await page.getByRole("tab", { name: "luna", exact: true }).waitFor();
      // Native browser drag, not only dispatched DOM events.
      const luna = page.getByRole("tab", { name: "luna", exact: true });
      await page.locator(".xterm-screen:visible").first().waitFor();
      await page.waitForTimeout(400);
      await page.getByRole("tablist", { name: "Terminal workspaces" }).evaluate(el => { el.scrollLeft = 0; });
      await luna.scrollIntoViewIfNeeded();
      const from = await luna.boundingBox();
      await page.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
      await page.mouse.down();
      await page.mouse.move(from.x + from.width / 2 + 15, from.y + from.height / 2, { steps: 4 });
      await page.locator("[data-tab-drag-preview]").waitFor({ state: "attached" });
      const preview = page.locator("[data-tab-drag-preview]");
      assert.equal(await preview.locator('button[aria-label^="Close "]').count(), 1);
      assert.match(await preview.evaluate(el => getComputedStyle(el).clipPath), /inset\(0px round 8px\)/);
      const deep = page.locator('[data-tab-slot="deep"]');
      await deep.scrollIntoViewIfNeeded();
      const to = await deep.boundingBox();
      await page.mouse.move(to.x + to.width - 8, to.y + to.height / 2, { steps: 5 });
      await page.mouse.move(to.x + to.width - 7, to.y + to.height / 2);
      const marker = deep.locator('[data-tab-insertion="after"]');
      await marker.waitFor();
      const markerStyle = await marker.evaluate(el => ({ color: getComputedStyle(el).backgroundColor, box: el.getBoundingClientRect().toJSON() }));
      assert.notEqual(markerStyle.color, "rgba(0, 0, 0, 0)");
      assert.equal(markerStyle.box.width, 3);
      assert(Math.abs(markerStyle.box.x - (to.x + to.width)) <= 3, "Marker sits at the full tab edge");
      const stripBox = await page.getByRole("tablist", { name: "Terminal workspaces" }).boundingBox();
      assert(markerStyle.box.x < stripBox.x + stripBox.width, "Marker remains visible at the scroll edge");
      if (process.env.PORTHUB_TEST_SCREENSHOT_DIR) {
        await page.screenshot({ path: path.join(process.env.PORTHUB_TEST_SCREENSHOT_DIR, `insertion-${width}.png`) });
        // Inspect the exact native bitmap source on a contrasting background.
        await preview.evaluate(el => { el.style.left = "24px"; el.style.top = "180px"; el.style.zIndex = "2147483647"; });
        await page.screenshot({ path: path.join(process.env.PORTHUB_TEST_SCREENSHOT_DIR, `preview-${width}.png`) });
      }
      await page.mouse.up();
      await page.waitForFunction(() => [...document.querySelectorAll("[data-tab-slot]")].map(el => el.dataset.tabSlot).join() === "deep,luna,condor");
      assert.equal(await preview.count(), 0, "Drag preview cleaned up after drop");
      assert.equal(await page.locator("[data-tab-insertion]").count(), 0);
      console.log("PASS native tab drag, visible insertion, clipped preview and cleanup", width);
      await context.close();
    }
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exit(1); });
