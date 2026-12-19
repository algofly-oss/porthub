const assert = require("node:assert/strict");
const fs = require("node:fs");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const browser = await launchBrowser();
  try {
    const page = await browser.newPage();
    await page.setContent('<div id="terminal"></div>');
    await page.addStyleTag({path: require.resolve("@xterm/xterm/css/xterm.css")});
    await page.addScriptTag({path: require.resolve("@xterm/xterm")});
    await page.addScriptTag({content: fs.readFileSync("ui/src/components/User/components/Terminals/typeahead.mjs","utf8").replace("export function","function")});
    await page.evaluate(() => {
      const term = new Terminal();
      term.open(document.getElementById("terminal"));
      term.focus();
      window.sent = "";
      term.onData(data => { window.sent += data; });
      window.abort = new AbortController();
      const update = attachTypeahead(term, abort.signal);
      window.feed = text => new Promise(resolve => term.write(text, () => {update(); resolve();}));
      window.lineText = () => term.buffer.active.getLine(0).translateToString(true);
    });
    const echo = text => page.evaluate(text => feed(text), text);
    const preview = () => page.locator("[data-typeahead]").textContent();
    await echo("user@host:~$ ");
    await page.keyboard.type("cat");
    assert.equal(await preview(),"");
    await echo("ca");
    assert.equal(await preview(),"t");
    await page.keyboard.type(" file");
    assert.equal(await preview(),"t file");
    assert.equal(await page.evaluate(() => lineText()),"user@host:~$ ca");
    assert.equal(await page.evaluate(() => sent),"cat file");
    await echo("t f");
    assert.equal(await preview(),"ile");
    await echo("ile");
    assert.equal(await preview(),"");
    await page.keyboard.press("Enter");
    await echo("\r\nPassword: ");
    await page.keyboard.type("secret");
    assert.equal(await preview(),"");
    await echo("\r\n$ ");
    await page.keyboard.type("pwd");
    await echo("pw");
    assert.equal(await preview(),"d");
    await echo("x");
    assert.equal(await preview(),"");
    await page.evaluate(() => abort.abort());
    assert.equal(await page.locator("[data-typeahead]").count(),0);
    console.log("PASS shell echo prediction, partial replies, mismatches, password and cleanup");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode=1; });
