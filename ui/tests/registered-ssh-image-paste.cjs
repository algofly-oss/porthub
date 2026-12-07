const assert = require("node:assert/strict");
const { readFile } = require("node:fs/promises");
const { resolve } = require("node:path");
const { launchBrowser } = require("./browser.cjs");

(async () => {
  const browser = await launchBrowser();
  const page = await browser.newPage();
  try {
    const packages = process.env.PORTHUB_TEST_NODE_MODULES || resolve(__dirname,"../node_modules");
    await page.route("http://localhost:19840/**",async route => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/xterm.js") return route.fulfill({contentType:"text/javascript",body:await readFile(resolve(packages,"@xterm/xterm/lib/xterm.js"))});
      if (path === "/paste.mjs") return route.fulfill({contentType:"text/javascript",body:await readFile(resolve(__dirname,"../src/components/User/components/Terminals/image-paste.mjs"))});
      return route.fulfill({contentType:"text/html",body:`<main></main><script src="/xterm.js"></script><script type="module">
        import {attachImagePaste,isPasteKey,IMAGE_LIMIT} from '/paste.mjs';
        window.sent=[];window.statuses=[];window.uploads=[];window.fail=false;window.hold=false;
        window.controller=new AbortController();window.term=new Terminal();term.open(document.querySelector('main'));term.focus();
        term.onData(data=>sent.push(data));term.attachCustomKeyEventHandler(event=>!isPasteKey(event));
        attachImagePaste(document.querySelector('main'),{signal:controller.signal,paste:text=>term.paste(text),status:text=>statuses.push(text),upload:async file=>{
          uploads.push({size:file.size,type:file.type});if(hold)await new Promise(r=>window.release=r);if(fail)throw Error('SFTP unavailable');return '/tmp/porthub-image.png';
        }});
        window.pasteFile=(size=20,type='image/png')=>{const data=new DataTransfer();data.items.add(new File([new Uint8Array(size)],'image.png',{type}));document.querySelector('.xterm-helper-textarea').dispatchEvent(new ClipboardEvent('paste',{bubbles:true,cancelable:true,clipboardData:data}));};
        window.pasteText=text=>{const data=new DataTransfer();data.setData('text/plain',text);document.querySelector('.xterm-helper-textarea').dispatchEvent(new ClipboardEvent('paste',{bubbles:true,cancelable:true,clipboardData:data}));};
        await new Promise(done=>term.write('\\x1b[?2004h',done));window.ready=true;
      </script>`});
    });
    await page.goto("http://localhost:19840/");await page.waitForFunction(()=>window.ready);
    await page.context().grantPermissions(["clipboard-read","clipboard-write"],{origin:"http://localhost:19840"});
    await page.evaluate(async()=>{
      const canvas=document.createElement("canvas");canvas.width=2;canvas.height=2;
      const blob=await new Promise(resolve=>canvas.toBlob(resolve));
      await navigator.clipboard.write([new ClipboardItem({"image/png":blob})]);
    });
    await page.keyboard.press("Control+v");
    await page.waitForFunction(()=>sent.length===1);
    assert.deepEqual(await page.evaluate(()=>sent),["\x1b[200~/tmp/porthub-image.png\x1b[201~"]);
    await page.evaluate(()=>pasteText("ordinary text"));
    assert.equal(await page.evaluate(()=>sent.at(-1)),"\x1b[200~ordinary text\x1b[201~");
    await page.evaluate(()=>pasteFile(50*1024*1024+1));
    assert.equal(await page.evaluate(()=>uploads.length),1);
    assert.match(await page.evaluate(()=>statuses.at(-1)),/50 MB/);
    await page.evaluate(()=>{fail=true;pasteFile();});
    await page.waitForFunction(()=>statuses.at(-1)==="SFTP unavailable");
    assert.equal(await page.evaluate(()=>sent.length),2);
    await page.evaluate(()=>{fail=false;hold=true;pasteFile();});
    await page.waitForFunction(()=>!!window.release);
    await page.evaluate(()=>{for(let size=21;size<=26;size++)pasteFile(size);hold=false;release();});
    await page.waitForFunction(()=>sent.length===9);
    assert.deepEqual(await page.evaluate(()=>uploads.slice(-7).map(file=>file.size)),[20,21,22,23,24,25,26]);
    await page.evaluate(()=>{release=null;hold=true;pasteFile();pasteFile();});
    await page.waitForFunction(()=>!!window.release);
    await page.evaluate(()=>{controller.abort();release();});
    await page.waitForTimeout(30);
    assert.equal(await page.evaluate(()=>sent.length),9);
    assert(!await page.evaluate(()=>sent.some(value=>value.includes('\x16'))));
    console.log("PASS xterm image bracketed paste, ordinary text, 50 MB limit, failed upload and cancelled terminal");
  } finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1});
