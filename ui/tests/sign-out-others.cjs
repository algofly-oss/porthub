const assert = require("node:assert/strict");
const {launchBrowser} = require("./browser.cjs");

(async () => {
  const base = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["127.0.0.1","localhost"].includes(base.hostname));
  const { makeDemoData, handleDemoRequest } = await import("../src/shared/demo/data.mjs");
  const browser = await launchBrowser();
  try {
    const page = await browser.newPage({ viewport: {width:402,height:874}, serviceWorkers:"block" });
    await page.addInitScript(() => { delete Object.getPrototypeOf(navigator).serviceWorker; });
    const state = makeDemoData();
    const sessions = [{id:"current",current:true,device_name:"Current browser"}, {id:"other",current:false,device_name:"Other browser"}];
    let requests = 0, release;
    await page.route("**/api/**", async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      if (path === "/api/auth/sessions") return route.fulfill({json:{data:sessions}});
      if (path === "/api/auth/sessions/revoke-others") {
        assert.equal(req.method(),"POST");
        if (++requests === 1) return route.fulfill({status:503,json:{detail:"Temporarily unavailable"}});
        await new Promise(resolve => {release = resolve});
        sessions.pop();
        return route.fulfill({json:{revoked:1}});
      }
      let json;
      try {json = handleDemoRequest(state,req.method().toLowerCase(),req.url(),req.postDataJSON()||{});}
      catch {json = {};}
      return route.fulfill({json:json||{}});
    });
    await page.goto(new URL("home?view=settings&tab=security",base).href);
    const action = page.getByRole("button",{name:"Sign out other devices",exact:true}).first();
    const dialog = page.getByRole("dialog",{name:"Sign out other devices?"});
    const submit = dialog.getByRole("button",{name:"Sign out other devices",exact:true});
    await action.click();
    await dialog.getByText(/This device stays signed in/).waitFor();
    await dialog.getByRole("button",{name:"Cancel"}).click();
    assert.equal(requests,0);
    await action.click();
    await submit.click();
    await dialog.getByRole("alert").waitFor();
    assert.equal(await dialog.getByRole("alert").innerText(),"Temporarily unavailable");
    await submit.click();
    await dialog.getByRole("button",{name:"Signing out…"}).waitFor();
    assert(await dialog.getByRole("button",{name:"Cancel"}).isDisabled());
    release();
    await dialog.waitFor({state:"hidden"});
    await page.getByText("This device",{exact:true}).waitFor();
    assert.equal(await page.getByText("Other browser",{exact:true}).count(),0);
    assert(await action.isDisabled());
    assert.equal(requests,2);
    assert.match(page.url(),/home\?view=settings/);
    console.log("PASS bulk sign-out cancel, error, retry, pending and current-session retention");
  } finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1});
