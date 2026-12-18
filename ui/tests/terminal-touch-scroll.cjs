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
        import {attachTouchScroll,terminalScrollDuration} from '/touch.mjs';
        window.term=new Terminal({cols:42,rows:25,scrollback:1000,smoothScrollDuration:terminalScrollDuration()});const el=document.querySelector('main');term.open(el);
        window.frames=[];term.onData(data=>frames.push(data));window.requests=[];window.tmux=false;
        window.controller=new AbortController();
        window.mount=(control=true)=>{controller.abort();controller=new AbortController();attachTouchScroll(term,el,{signal:controller.signal,canControl:control,scrollTmux:async lines=>{requests.push(lines);return tmux;}})};
        mount();await new Promise(done=>term.write(Array.from({length:200},(_,i)=>'history '+i+'\\r\\n').join(''),done));window.ready=true;
      </script>`});
    });
    await page.goto("http://localhost:19840");await page.waitForFunction(()=>window.ready);
    const cdp=process.env.REVIEW_BROWSER === "webkit" ? null : await context.newCDPSession(page);
    async function dispatch(type, points) {
      if (cdp) return cdp.send("Input.dispatchTouchEvent", {type,touchPoints:points});
      await page.evaluate(async ({type,points}) => {
        const event = new Event(type.toLowerCase(), {bubbles:true,cancelable:true});
        Object.defineProperty(event, "touches", {value:points.map(({x,y})=>({clientX:x,clientY:y}))});
        document.querySelector("main").dispatchEvent(event);
        await new Promise(requestAnimationFrame);
      },{type,points});
    }
    async function swipe(start,end,checkMotion=false){
      await dispatch("touchStart",[{x:140,y:start}]);
      for(let i=1;i<=8;i++)await dispatch("touchMove",[{x:140,y:start+(end-start)*i/8}]);
      const beforeRelease=await page.evaluate(()=>term.buffer.active.viewportY);
      if(checkMotion) assert(await page.evaluate(()=>term.buffer.active.viewportY<term.buffer.active.baseY),"history moves while finger is down");
      await dispatch("touchEnd",[]);
      await page.waitForTimeout(250);
      if(checkMotion) assert(await page.evaluate(()=>term.buffer.active.viewportY)<beforeRelease,"a flick coasts after release");
    }
    // A single large touch event is typical when the phone is busy painting.
    // Inspect delivery before yielding to a timer or a second animation frame.
    async function dragRows(rows) {
      return page.evaluate(rows=>{
        const el=document.querySelector("main");
        const height=term.element.querySelector(".xterm-screen").getBoundingClientRect().height/term.rows;
        const before=term.buffer.active.viewportY;
        function emit(type,y) {
          const e=new Event(type,{bubbles:true,cancelable:true});
          Object.defineProperty(e,"touches",{value:[{clientX:140,clientY:y}]});
          el.dispatchEvent(e);
        }
        emit("touchstart",100);
        emit("touchmove",100+rows*height);
        const reports=frames.slice(), delta=before-term.buffer.active.viewportY;
        emit("touchcancel",0);
        return {reports,delta};
      },rows);
    }
    assert.equal((await dragRows(4)).delta,4,"all four local rows move within the first touch event");
    await swipe(100,300,true);
    assert(await page.evaluate(()=>term.buffer.active.viewportY<term.buffer.active.baseY),"swiping down reveals older shell output");
    assert.deepEqual(await page.evaluate(()=>frames),[],"shell scrolling must not type commands");
    await page.evaluate(async()=>{await new Promise(done=>term.write('\x1b[?1049h',done));tmux=true;requests=[];mount();});
    await swipe(100,300);
    assert(await page.evaluate(()=>requests.some(lines=>lines<0)),"tmux mouse-off swipe requests older history");
    await page.evaluate(()=>new Promise(done=>{frames=[];requests=[];term.write('\x1b[?1002h\x1b[?1006h',done)}));
    const movement=await dragRows(6);
    assert.equal(movement.reports.filter(report=>report.startsWith('\x1b[<64;')).length,6,"a six-row swipe delivers six wheel steps immediately");
    await swipe(100,300);
    assert(await page.evaluate(()=>frames.some(frame=>frame.startsWith('\x1b[<64;'))),"mouse-aware TUIs receive native wheel reports");
    assert.equal(await page.evaluate(()=>requests.length),0);
    await page.evaluate(async()=>{await new Promise(done=>term.write('\x1b[?1049l',done));frames=[];requests=[];mount(false);term.scrollToBottom();});
    await swipe(100,300);
    assert(await page.evaluate(()=>term.buffer.active.viewportY<term.buffer.active.baseY));
    assert.deepEqual(await page.evaluate(()=>frames),[]);assert.deepEqual(await page.evaluate(()=>requests),[]);
    console.log("PASS mobile touch history, tmux fallback, application wheel reports and view-only isolation");
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1});
