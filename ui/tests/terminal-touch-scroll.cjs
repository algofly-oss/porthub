const assert=require("node:assert/strict");
const {readFile}=require("node:fs/promises");
const {resolve}=require("node:path");
const {launchBrowser}=require("./browser.cjs");
(async()=>{
  const browser=await launchBrowser();
  try {
    const context=await browser.newContext({viewport:{width:402,height:800},hasTouch:true,isMobile:true});
    const page=await context.newPage(), packages=process.env.PORTHUB_TEST_NODE_MODULES;
    const files={"/xterm.js":[resolve(packages,"@xterm/xterm/lib/xterm.js"),"text/javascript"],"/xterm.css":[resolve(packages,"@xterm/xterm/css/xterm.css"),"text/css"],"/touch.mjs":[resolve(__dirname,"../src/components/User/components/Terminals/touch-scroll.mjs"),"text/javascript"]};
    await page.route("http://localhost:19840/**",async route=>{
      const file=files[new URL(route.request().url()).pathname];
      if(file)return route.fulfill({body:await readFile(file[0]),contentType:file[1]});
      await route.fulfill({contentType:"text/html",body:`<meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/xterm.css"><style>body{margin:0;background:#000}main{width:390px;height:550px;overflow:hidden;}</style><main></main><script src="/xterm.js"></script><script type="module">
        import {attachTouchScroll} from '/touch.mjs';
        window.term=new Terminal({cols:42,rows:25,scrollback:1000});const el=document.querySelector('main');term.open(el);
        window.frames=[];term.onData(data=>frames.push(data));window.requests=[];window.tmux=false;
        window.controller=new AbortController();
        window.mount=(control=true)=>{controller.abort();controller=new AbortController();attachTouchScroll(term,el,{signal:controller.signal,canControl:control,scrollTmux:async lines=>{requests.push(lines);return tmux;}})};
        mount();await new Promise(done=>term.write(Array.from({length:200},(_,i)=>'history '+i+'\\r\\n').join(''),done));window.ready=true;
      </script>`});
    });
    await page.goto("http://localhost:19840");await page.waitForFunction(()=>window.ready);
    const cdp=await context.newCDPSession(page);
    async function swipe(start,end){
      await cdp.send("Input.dispatchTouchEvent",{type:"touchStart",touchPoints:[{x:140,y:start}]});
      for(let i=1;i<=8;i++)await cdp.send("Input.dispatchTouchEvent",{type:"touchMove",touchPoints:[{x:140,y:start+(end-start)*i/8}]});
      await cdp.send("Input.dispatchTouchEvent",{type:"touchEnd",touchPoints:[]});
      await page.waitForTimeout(250);
    }
    await swipe(100,300);
    assert(await page.evaluate(()=>term.buffer.active.viewportY<term.buffer.active.baseY),"swiping down reveals older shell output");
    assert.deepEqual(await page.evaluate(()=>frames),[],"shell scrolling must not type commands");
    await page.evaluate(async()=>{term.scrollToBottom();tmux=true;requests=[];mount();});
    await swipe(100,300);
    assert(await page.evaluate(()=>requests.some(lines=>lines<0)),"tmux mouse-off swipe requests older history");
    await page.evaluate(()=>new Promise(done=>{frames=[];requests=[];term.write('\x1b[?1002h\x1b[?1006h',done)}));
    await swipe(100,300);
    assert(await page.evaluate(()=>frames.some(frame=>frame.startsWith('\x1b[<64;'))),"mouse-aware TUIs receive native wheel reports");
    assert.equal(await page.evaluate(()=>requests.length),0);
    await page.evaluate(()=>{frames=[];requests=[];mount(false);term.scrollToBottom();});
    await swipe(100,300);
    assert(await page.evaluate(()=>term.buffer.active.viewportY<term.buffer.active.baseY));
    assert.deepEqual(await page.evaluate(()=>frames),[]);assert.deepEqual(await page.evaluate(()=>requests),[]);
    console.log("PASS mobile touch history, tmux fallback, application wheel reports and view-only isolation");
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1});
