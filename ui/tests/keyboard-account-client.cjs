const assert=require('node:assert/strict'),fs=require('node:fs');
const {launchBrowser}=require('./browser.cjs');
(async()=>{
 const base=process.env.PORTHUB_TEST_UI_URL;assert.equal(new URL(base).hostname,'127.0.0.1');
 const {makeDemoData,handleDemoRequest}=await import('../src/shared/demo/data.mjs');const state=makeDemoData();
 state.uiState={keyboard:{revision:1,state:{preferences:{lastClientId:'saved',touchpad:true,mouseButtons:true}}}};
 const models=JSON.parse(fs.readFileSync('crates/porthub-api/src/keyboard/models.json','utf8')).map((m,i)=>({...m,installed:i===0}));
 const browser=await launchBrowser();const sockets=[];let offline=false;
 try{
  async function device(){
   const context=await browser.newContext({viewport:{width:1280,height:900},serviceWorkers:'block'});
   await context.addInitScript(()=>{delete Object.getPrototypeOf(navigator).serviceWorker;const set=Storage.prototype.setItem;window.localWrites=[];Storage.prototype.setItem=function(k,v){if(this===localStorage){window.localWrites.push(k);throw Error('No local persistence');}return set.call(this,k,v);};});
   await context.route('**/api/**',async route=>{const req=route.request(),path=new URL(req.url()).pathname;let json;
    if(path==='/api/keyboard/targets')json={targets:[{id:'first',name:'First client',online:true,kind:'agent'},{id:'saved',name:'Saved Mac',online:!offline,kind:'agent'},{id:'fails',name:'Fails',online:true,kind:'agent'}]};
    else if(path==='/api/keyboard/speech')json={settings:{enabled:true,model:models[0].id},models};
    else{try{json=handleDemoRequest(state,req.method().toLowerCase(),req.url(),req.postData()||{});}catch{json={};}}
    await route.fulfill({json:json||{}});
   });
   await context.routeWebSocket('**/api/keyboard/control/**',ws=>{sockets.push(ws.url());if(ws.url().includes('fails')){ws.close({code:1011,reason:'Fixture unavailable'});return;}ws.send(JSON.stringify({type:'ready',session:'fixture',clipboard:true,direct:false}));});
   const page=await context.newPage();await page.goto(base+'/home?view=keyboard');return{page,context};
  }
  const a=await device();const connect=a.page.getByRole('button',{name:'Connect',exact:true});await connect.waitFor();await a.page.waitForFunction(()=>document.querySelector('[aria-label="Connect"]')?.getAttribute('title')==='Connect to Saved Mac');assert.equal(sockets.length,0);await connect.click();await a.page.getByRole('button',{name:'Disconnect',exact:true}).waitFor();assert.match(sockets.at(-1),/saved/);
  await a.page.getByRole('button',{name:'Keyboard clients',exact:true}).click();await a.page.getByRole('tab',{name:'Models',exact:true}).click();const search=a.page.getByLabel('Search available models');await search.fill('Moonshine');await a.page.getByText('2 of 8 models',{exact:false}).waitFor();await search.fill('not-a-real-model');await a.page.getByText('No models match your search.').waitFor();await search.fill('');
  const b=await device();await b.page.waitForFunction(()=>document.querySelector('[aria-label="Connect"]')?.title==='Connect to Saved Mac');await b.page.getByRole('button',{name:'Connect',exact:true}).click();await b.page.getByRole('button',{name:'Disconnect',exact:true}).waitFor();
  await b.page.getByRole('button',{name:'Disconnect',exact:true}).click();await b.page.getByRole('button',{name:'Keyboard clients',exact:true}).click();await b.page.getByLabel('Keyboard client',{exact:true}).click();await b.page.getByRole('option',{name:'Fails',exact:true}).click();await b.page.getByRole('button',{name:'Connect client',exact:true}).click();await b.page.waitForTimeout(700);assert.equal(state.uiState.keyboard.state.preferences.lastClientId,'saved','failed connection cannot overwrite saved client');
  offline=true;const c=await device();await c.page.waitForFunction(()=>document.querySelector('[aria-label="Connect"]')?.title==='Connect to Saved Mac');assert.equal(await c.page.getByRole('button',{name:'Connect',exact:true}).isDisabled(),true,'offline saved client cannot silently switch to first online');
  assert.deepEqual(await a.page.evaluate(()=>localWrites),[]);assert.deepEqual(await b.page.evaluate(()=>localWrites),[]);
  console.log('PASS saved-client single-click, second device, failure/offline safety, model search and no localStorage writes');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1});
