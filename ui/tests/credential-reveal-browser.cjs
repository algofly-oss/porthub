const assert=require('node:assert/strict');
const {launchBrowser}=require('./browser.cjs');
(async()=>{
 const base=process.env.PORTHUB_TEST_UI_URL;assert.equal(new URL(base).hostname,'127.0.0.1');
 const {makeDemoData,handleDemoRequest}=await import('../src/shared/demo/data.mjs');
 const browser=await launchBrowser();
 try {for(const width of [1440,402]){
  const state=makeDemoData(),context=await browser.newContext({viewport:{width,height:900},hasTouch:width===402,serviceWorkers:'block',acceptDownloads:true});
  await context.addInitScript(()=>{delete Object.getPrototypeOf(navigator).serviceWorker;});
  const host={id:'507f1f77bcf86cd799439011',name:'Fixture',hasCredentials:true,host:'localhost',port:22,username:'tester',method:'key'};
  let proofs=[],reads=0,method='password';const errors=[];
  await context.route('**/api/**',async route=>{
   const req=route.request(),path=new URL(req.url()).pathname;let json,status=200;
   if(path==='/api/ssh-hosts')json={hosts:[host],machines:[],groups:[]};
   else if(path==='/api/ssh-sessions')json={sessions:[]};
   else if(path==='/api/auth/secret-access'){
    if(req.method()==='GET')json={method};else{const body=req.postDataJSON();proofs.push(body);if(body.proof!==(method==='totp'?'123456':'account-password')){status=401;json={detail:'Incorrect verification.'};}else json={token:'fixture-grant',expiresAt:Date.now()+300000};}
   } else if(path.endsWith('/credentials')){reads++;assert.equal(req.headers()['x-porthub-secret-access'],'fixture-grant');json={entries:[{hopIndex:null,credential:{privateKey:'-----BEGIN PRIVATE KEY-----\nfixture-key\n-----END PRIVATE KEY-----',passphrase:'fixture-passphrase',certificate:'ssh-ed25519-cert-v01@openssh.com fixture'}}]};}
   else{try{json=handleDemoRequest(state,req.method().toLowerCase(),req.url(),req.postData()||{});}catch{json={};}}
   await route.fulfill({status,json:json||{}});
  });
  const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));
  await page.goto(base+'/home?view=terminals');await page.getByRole('button',{name:'Edit Fixture',exact:true}).click();
  assert.equal(reads,0);await page.getByRole('button',{name:'Reveal credentials',exact:true}).click();
  await page.getByLabel('Account password',{exact:true}).fill('wrong');await page.getByRole('button',{name:'Verify and reveal'}).click();await page.getByRole('alert').getByText('Incorrect verification.').waitFor();assert.equal(reads,0);
  await page.getByLabel('Account password',{exact:true}).fill('account-password');await page.getByRole('button',{name:'Verify and reveal'}).click();
  await page.getByRole('button',{name:'Download private key',exact:true}).waitFor();assert.equal(reads,1);assert.equal(proofs.at(-1).scope,'ssh-host:'+host.id);
  await page.getByRole('button',{name:'Show saved private key',exact:true}).click();assert.match(await page.getByLabel('Saved private key',{exact:true}).inputValue(),/fixture-key/);
  const downloaded=page.waitForEvent('download');await page.getByRole('button',{name:'Download private key',exact:true}).click();const file=await downloaded;assert.match(file.suggestedFilename(),/\.pem$/);await file.delete();
  await page.screenshot({path:`/tmp/ph-secret-${width}.png`});
  await page.getByRole('button',{name:'Close SSH settings',exact:true}).click();await page.getByRole('button',{name:'Edit Fixture',exact:true}).click();assert.equal(await page.getByRole('button',{name:'Download private key',exact:true}).count(),0);
  method='totp';await page.getByRole('button',{name:'Reveal credentials',exact:true}).click();await page.getByLabel('Authenticator code',{exact:true}).fill('123456');await page.getByRole('button',{name:'Verify and reveal'}).click();await page.getByRole('button',{name:'Download certificate',exact:true}).waitFor();
  await page.getByRole('button',{name:'Lock credentials',exact:true}).click();assert.equal(await page.getByLabel('Saved private key',{exact:true}).count(),0);assert.deepEqual(errors,[]);
  console.log('PASS credential verification, download, close/lock and TOTP UI',width);await context.close();
 }}finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1});
