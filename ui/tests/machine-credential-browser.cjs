const assert=require('node:assert/strict');const{launchBrowser}=require('./browser.cjs');
(async()=>{const base=process.env.PORTHUB_TEST_UI_URL;assert.equal(new URL(base).hostname,'127.0.0.1');const{makeDemoData,handleDemoRequest}=await import('../src/shared/demo/data.mjs');const browser=await launchBrowser();
try{for(const registered of [true,false]){
 const state=makeDemoData();state.machines=state.machines.slice(0,1);const m=state.machines[0];m.registration_protected=registered;delete m.token;
 let issues=0;let reads=0;const errors=[];const context=await browser.newContext({viewport:{width:registered?1280:360,height:900},userAgent:registered?'Desktop':'Android',serviceWorkers:'block'});await context.addInitScript(()=>{delete Object.getPrototypeOf(navigator).serviceWorker;});
 await context.route('**/api/**',async route=>{const req=route.request(),path=new URL(req.url()).pathname;let json,status=200;const headers={};
  if(path==='/api/auth/secret-access')json=req.method()==='GET'?{method:'password'}:{token:'grant',expiresAt:Date.now()+300000};
  else if(path==='/api/access/private/peers'){
    assert.equal(req.method(),'POST');
    assert.equal(req.postDataJSON().machine_id,m._id);
    if(registered) assert.equal(req.headers()['x-porthub-secret-access'],'grant');
    issues++;
    json={install_url:'https://fixture.test/install/'+'x'.repeat(32),hostname:'phone.phub',expires_in:600};
  }
  else if(path.startsWith('/api/machines/command/')){reads++;if(registered&&req.headers()['x-porthub-secret-access']!=='grant'){status=403;headers['x-porthub-verification-required']='true';json={detail:'Verify identity'};}else json={data:{command:"curl -fsSL 'https://fixture.test/install/secret-ticket' | bash",bootstrap_url:'https://fixture.test/install/secret-ticket',client_setup:{defaults:{public_base_url:'https://fixture.test'},overrides:{}}}};}
  else{try{json=handleDemoRequest(state,req.method().toLowerCase(),req.url(),req.postData()||{});}catch{json={};}}
  await route.fulfill({status,headers,json:json||{}});
 });
 const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));await page.goto(base+`/home?view=machines&machine=${m._id}&machineTab=credentials`);
 await page.getByText('Client Setup',{exact:true}).waitFor();
 if(registered){await page.getByRole('button',{name:'Reveal bootstrap command',exact:true}).waitFor();assert.equal(reads,0);assert(!await page.locator('body').textContent().then(t=>t.includes('secret-ticket')));await page.getByRole('button',{name:'Reveal bootstrap command',exact:true}).click();await page.getByLabel('Account password',{exact:true}).fill('owner-password');await page.getByRole('button',{name:'Verify and reveal'}).click();}
 if(!registered){
   const android=page.getByRole('button',{name:'Android',exact:true});
   await page.getByRole('button',{name:'Create QR code'}).waitFor();
   assert.equal(await android.getAttribute('aria-pressed'),'true');
   assert(await android.evaluate(el=>el.getBoundingClientRect().right<=window.innerWidth));
   assert.equal(await page.getByText(/curl -fsSL/).count(),0);
   await page.getByRole('button',{name:'Linux',exact:true}).click();
 }
 await page.getByText("curl -fsSL 'https://fixture.test/install/secret-ticket' | bash",{exact:true}).waitFor();
 assert.equal(await page.getByRole('button',{name:'Copy machine token',exact:true}).count(),0);
 for(const os of ['Android','iOS']){
   await page.getByRole('button',{name:os,exact:true}).click();
   assert.equal(await page.getByText(/curl -fsSL/).count(),0);
   assert.equal(await page.getByText('phone.phub').count(),0);
   await page.getByRole('button',{name:'Create QR code'}).click();
   await page.getByText('phone.phub',{exact:true}).waitFor();
   await page.getByRole('button',{name:'Copy device link'}).waitFor();
 }
 assert.equal(issues,2);
 if(registered){await page.getByRole('button',{name:'Linux',exact:true}).click();await page.getByRole('button',{name:'Lock credentials',exact:true}).click();await page.getByRole('button',{name:'Reveal bootstrap command',exact:true}).waitFor();assert(!await page.locator('body').textContent().then(t=>t.includes('secret-ticket')));}
 assert.deepEqual(errors,[]);console.log('PASS machine installer disclosure',registered?'registered/offline gate':'fresh visible');await context.close();
}}finally{await browser.close();}})().catch(e=>{console.error(e);process.exitCode=1});
