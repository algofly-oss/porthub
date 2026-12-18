const assert = require("node:assert/strict");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const { makeDemoData } = await import("../src/shared/demo/data.mjs");
  const browser = await launchBrowser();
  try {
    for (const width of [1440, 402]) {
      const state = makeDemoData();
      const host = state.machines[1];
      host.name = "A private test";
      host.default_private_domain = "studio.phub";
      const rule = state.connections.find(row => row.machine_id === host._id);
      Object.assign(rule, { service_name: "A private service", internal_ip: "0.0.0.0", internal_port: 8473, external_port: 25975, enabled: false });
      const context = await browser.newContext({ viewport: { width, height: 950 } });
      await context.addInitScript(data => sessionStorage.setItem("porthub-demo-v1", JSON.stringify(data)), state);
      const page = await context.newPage();
      page.setDefaultTimeout(7000);
      await page.goto(process.env.REVIEW_ORIGIN + "/home?demo=1&view=machines");
      await page.getByRole("button", {name: "Configure " + host.name, exact: true}).click();
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("button", {name: "Ports", exact: true}).click();
      const row = dialog.getByRole("row").filter({hasText: rule.service_name});
      const link = row.getByRole("link", {name: /studio\.phub:8473/});
      await link.waitFor({timeout: 8000});
      assert.equal((await link.innerText()).trim(), "studio.phub:8473");
      const forwarding = row.getByRole("cell").filter({hasText: "0.0.0.0:8473"});
      assert.equal(await forwarding.getByRole("link", {name: /studio\.phub:8473/}).count(), 1);
      if (width >= 768) assert.equal(await forwarding.getByRole("link", {name: /25975/}).count(), 0);
      assert.equal(await link.getAttribute("href"), "http://studio.phub:8473");
      assert.equal(await link.getAttribute("target"), "_blank");
      assert.equal(await row.getByRole("link", {name: /25975/}).count(), 1);
      await context.route("http://studio.phub:8473/**", route => route.fulfill({body: "Private service"}));
      const [opened] = await Promise.all([context.waitForEvent("page"), link.click()]);
      await opened.getByText("Private service").waitFor();
      assert(await link.isVisible(), "Opening private address must not edit the rule");
      console.log("PASS private service and gateway links at", width);
      await context.close();
    }
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
