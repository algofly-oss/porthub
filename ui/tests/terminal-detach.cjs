const assert = require("node:assert/strict");
const fs = require("node:fs");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const browser = await launchBrowser();
  try {
    const page = await browser.newPage();
    await page.setContent('<div id="terminal"></div>');
    await page.addStyleTag({ path: require.resolve("@xterm/xterm/css/xterm.css") });
    await page.addScriptTag({ path: require.resolve("@xterm/xterm") });
    await page.addScriptTag({ content: fs.readFileSync("ui/src/components/User/components/Terminals/input.mjs", "utf8").replace("export function", "function") });
    await page.evaluate(() => {
      window.term = new Terminal();
      term.open(document.querySelector("#terminal"));
      term.focus();
      window.input = [];
      window.tmux = attachTerminalInput(term, bytes => input.push(String.fromCharCode(...bytes)));
    });
    const read = () => page.evaluate(() => input.splice(0).join(""));
    const write = data => page.evaluate(data => new Promise(done => term.write(data, done)), data);
    for (const sgr of [true, false]) {
      for (const menu of [true, false]) {
        await write("\x1b[?1049h\x1b[?1003h" + (sgr ? "\x1b[?1006h" : ""));
        await page.mouse.move(60, 60);
        assert.match(await read(), sgr ? /^\x1b\[<35;/ : /^\x1b\[M/);
        if (menu) await page.evaluate(() => tmux("d"));
        else {
          await page.keyboard.press("Control+b");
          await page.keyboard.press("d");
        }
        // Delay the remote reset until after the pointer crosses the terminal.
        await page.mouse.move(90, 60);
        await page.mouse.down();
        await page.mouse.up();
        await page.keyboard.type("echo ok");
        assert.equal(await read(), "\x02decho ok");
        await write("\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1049l");
        await page.mouse.move(120, 60);
        assert.equal(await read(), "");
      }
    }
    console.log("PASS tmux menu and keyboard detach, mouse motion, clicks, typing and reattach");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
