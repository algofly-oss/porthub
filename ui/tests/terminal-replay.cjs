const assert = require("node:assert/strict");
const fs = require("node:fs");
const { launchBrowser } = require("./browser.cjs");
(async () => {
  const browser = await launchBrowser();
  try {
    const page = await browser.newPage();
    await page.setContent('<div id="terminal"></div>');
    await page.addScriptTag({ path: require.resolve("@xterm/xterm") });
    await page.addScriptTag({ content: fs.readFileSync("ui/src/components/User/components/Terminals/output.mjs", "utf8").replace("export function", "function") });
    const result = await page.evaluate(async () => {
      const replies = [];
      const queries = "\x1b]10;?\x07\x1b]11;?\x07\x1b[c\x1b[>c";
      for (let refresh = 0; refresh < 3; refresh++) {
        const term = new Terminal();
        term.open(document.querySelector("#terminal"));
        const write = terminalOutput(term);
        term.onData(data => replies.push(data));
        await write(queries.repeat(20), true);
        if (replies.length) throw Error("Replay sent input");
        // Queue live data immediately behind a replay to cover asynchronous parsing.
        const replay = write(queries, true);
        const live = write(queries, false);
        await Promise.all([replay, live]);
        if (!replies.some(reply => reply.includes("rgb:"))) throw Error("Live query lost");
        replies.length = 0;
        // A burst must reach xterm in the same turn, without waiting a
        // browser timer per frame. Callbacks still delimit resize operations.
        const original = term.write.bind(term);
        let submitted = 0;
        term.write = (...args) => { submitted++; original(...args); };
        const completed = [];
        const burst = Array.from({length: 100}, (_, i) =>
          write("x", false, () => completed.push(i)));
        if (submitted !== burst.length) throw Error("Live writes serialized behind callbacks");
        await Promise.all(burst);
        if (completed.some((value, i) => value !== i)) throw Error("Frame order changed");
        term.dispose();
      }
      const readonly = new Terminal({ disableStdin: true });
      readonly.open(document.querySelector("#terminal"));
      readonly.onData(data => replies.push(data));
      const write = terminalOutput(readonly);
      await write(queries, true);
      await write(queries, false);
      const disabled = readonly.options.disableStdin;
      readonly.dispose();
      return { replies, disabled };
    });
    assert.deepEqual(result, { replies: [], disabled: true });
    console.log("PASS replay refreshes emit no replies; live queries work; read-only preserved");
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
