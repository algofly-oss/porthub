const assert = require("node:assert/strict");
const { readFile } = require("node:fs/promises");
const { resolve } = require("node:path");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const browser = await launchBrowser();
  const page = await browser.newPage();
  try {
    const packages = process.env.PORTHUB_TEST_NODE_MODULES || resolve(__dirname, "../node_modules");
    const files = {
      "/xterm.js": [resolve(packages, "@xterm/xterm/lib/xterm.js"), "text/javascript"],
      "/xterm.css": [resolve(packages, "@xterm/xterm/css/xterm.css"), "text/css"],
      "/clipboard.mjs": [resolve(__dirname, "../src/components/User/components/Terminals/clipboard.mjs"), "text/javascript"],
    };
    await page.route("http://localhost:19840/**", async route => {
      const file = files[new URL(route.request().url()).pathname];
      if (file) return route.fulfill({body: await readFile(file[0]), contentType: file[1]});
      await route.fulfill({contentType: "text/html", body: `<link rel="stylesheet" href="/xterm.css"><main></main><script src="/xterm.js"></script><script type="module">
        import {attachTerminalClipboard, decodeClipboardOSC} from "/clipboard.mjs";
        window.writes=[]; window.denied=[]; window.simulateDenied=false;
        Object.defineProperty(navigator,"clipboard",{value:{writeText:async text=>{if(simulateDenied)throw Error();writes.push(text)}}});
        document.execCommand=()=>false;
        const el=document.querySelector("main"); window.term=new Terminal({cols:50,rows:8});
        term.open(el); term.focus(); window.cleanup=attachTerminalClipboard(term,el,text=>denied.push(text));
        window.decode=decodeClipboardOSC; window.output=data=>new Promise(done=>term.write(data,done));
        await output("Hello clipboard");window.initialized=true;
      </script>`});
    });
    await page.goto("http://localhost:19840/");
    await page.waitForFunction(() => window.initialized);
    const area = await page.locator(".xterm-screen").boundingBox();
    const cell = area.width / 50, y = area.y + area.height / 16;
    async function drag() {
      await page.mouse.move(area.x + cell * .1, y);
      await page.mouse.down();
      await page.mouse.move(area.x + cell * 5.1, y, {steps: 7});
      await page.mouse.up();
    }
    async function osc(text, wrapped = false) {
      const seq = "\x1b]52;c;" + Buffer.from(text).toString("base64") + "\x07";
      await page.evaluate(data => output(data), wrapped ? "\x1bPtmux;" + seq.replaceAll("\x1b","\x1b\x1b") + "\x1b\\" : seq);
    }
    await osc("unsolicited");
    assert.deepEqual(await page.evaluate(() => writes), []);
    await drag();
    await page.waitForFunction(() => writes.includes("Hello"));
    assert.equal(await page.evaluate(() => term.getSelection()), "Hello");
    await page.evaluate(() => output("\x1b[?1003h\x1b[?1006h"));
    await drag();
    await osc("選択 ✓");
    await page.waitForFunction(() => writes.includes("選択 ✓"));
    await osc("duplicate");
    await drag();
    await osc("tmux 🐚", true);
    await page.waitForFunction(() => writes.includes("tmux 🐚"));
    for (const count of [2, 3]) {
      await page.mouse.click(area.x + cell * 2, y, { clickCount: count });
      await osc("click count " + count);
      await page.waitForFunction(n => writes.includes("click count " + n), count);
      await osc("duplicate");
    }
    await page.evaluate(() => { simulateDenied = true; });
    await drag();
    await osc("retry me");
    await page.waitForFunction(() => denied.includes("retry me"));
    await page.evaluate(() => { simulateDenied = false; cleanup(); });
    await drag();
    await osc("disposed");
    assert(!await page.evaluate(() => writes.some(t=>["unsolicited","duplicate","disposed","retry me"].includes(t))));
    for (const invalid of ["c;?", "c;/?==", "c;"+"A".repeat(1400000)])
      assert.equal(await page.evaluate(v=>decode(v),invalid),null);
    console.log("PASS real xterm drag, mouse-captured OSC 52, tmux passthrough, denied writes, one-use gesture, disposal and payload bounds");
  } finally { await browser.close(); }
})().catch(error=>{console.error(error);process.exitCode=1});
