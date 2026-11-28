// The auth API and QR are real; unrelated dashboard data uses the existing demo fixture.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');
const {launchBrowser} = require('./browser.cjs');
function totp(secret, step) {
  let bits=0,value=0; const bytes=[];
  for(const char of secret){value=(value<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);bits+=5;if(bits>=8){bits-=8;bytes.push((value>>>bits)&255);value&=(1<<bits)-1;}}
  const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(step));
  const hash=crypto.createHmac('sha1',Buffer.from(bytes)).update(counter).digest();
  return String((hash.readUInt32BE(hash[hash.length-1]&15)&0x7fffffff)%1000000).padStart(6,'0');
}
(async()=>{
 const directory=process.env.PORTHUB_TOTP_BROWSER_FIXTURE_DIR;
 const fixture=JSON.parse(await fs.readFile(directory+'/fixture.json','utf8'));
  const ui = new URL(process.env.PORTHUB_TEST_UI_URL);
  const api = new URL(fixture.baseUrl);
  assert(['localhost', '127.0.0.1'].includes(ui.hostname));
  assert(['localhost', '127.0.0.1'].includes(api.hostname));
  const authPath = path => path.startsWith('/api/auth/') || path.startsWith('/api/account/');
  const proxy = http.createServer((req, res) => {
    const target = authPath(req.url) ? api : ui;
    const upstream = http.request({hostname:target.hostname, port:target.port, method:req.method, path:req.url, headers:req.headers}, reply => {
      res.writeHead(reply.statusCode, reply.headers); reply.pipe(res);
    });
    upstream.on('error', () => {res.writeHead(502); res.end();});
    req.pipe(upstream);
  });
  const sockets = new Set();
  proxy.on('connection', socket => {sockets.add(socket); socket.on('close', () => sockets.delete(socket));});
  proxy.on('upgrade', (req, socket, head) => {
    const target = authPath(req.url) ? api : ui;
    const upstream = http.request({hostname:target.hostname, port:target.port, method:'GET', path:req.url, headers:req.headers});
    upstream.on('upgrade', (reply, remote, remoteHead) => {
      socket.write(`HTTP/1.1 ${reply.statusCode} ${reply.statusMessage}\r\n`);
      for (const [key, value] of Object.entries(reply.headers)) socket.write(`${key}: ${value}\r\n`);
      socket.write('\r\n');
      if (remoteHead.length) socket.write(remoteHead);
      if (head.length) remote.write(head);
      remote.pipe(socket); socket.pipe(remote);
      socket.on('error', () => remote.destroy()); remote.on('error', () => socket.destroy());
      socket.on('close', () => remote.destroy()); remote.on('close', () => socket.destroy());
    });
    upstream.on('response', reply => {socket.end(`HTTP/1.1 ${reply.statusCode} Denied\r\nConnection: close\r\n\r\n`);});
    upstream.on('error', () => socket.destroy()); upstream.end();
  });
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${proxy.address().port}`;

  const browser=await launchBrowser();
  try{
    const context=await browser.newContext({viewport:{width:1440,height:900},serviceWorkers:'block'});
    await context.addCookies([{name:fixture.cookieName,value:fixture.token,url:base}]);
    const page=await context.newPage();
    const {makeDemoData,handleDemoRequest}=await import('../src/shared/demo/data.mjs');
    const state=makeDemoData();
    await page.route('**/api/**',async route=>{
      const req=route.request(),path=new URL(req.url()).pathname;
      if(authPath(path))return route.continue();
      let body;try{body=handleDemoRequest(state,req.method().toLowerCase(),req.url(),req.postDataJSON()||{});}catch{body={};}
      await route.fulfill({contentType:'application/json',body:JSON.stringify(body||{})});
    });
    await page.route('**/socket.io/**',route=>route.abort());
    await page.goto(base+'/home?view=settings&tab=security');
    await page.getByRole('button',{name:'Set up authenticator',exact:true}).click();
    let dialog=page.getByRole('dialog');
    await dialog.getByLabel('Current password',{exact:true}).fill(fixture.password);
    const enrollment=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/auth/2fa/enroll'&&r.ok());
    await dialog.getByRole('button',{name:'Continue',exact:true}).click();
    const setup=await (await enrollment).json();
    const qr=page.getByRole('img',{name:'Authenticator setup QR code'});
    await qr.screenshot({path:directory+'/qr.png'});
    const decoded=execFileSync('python3',['-c','import cv2,sys; print(cv2.QRCodeDetector().detectAndDecode(cv2.imread(sys.argv[1]))[0])',directory+'/qr.png'],{encoding:'utf8'}).trim();
    assert.equal(decoded,setup.uri,'A real authenticator must be able to scan the rendered QR');
    assert.equal(new URL(decoded).searchParams.get('secret'),setup.secret);
    const setupStep=Math.floor(Date.now()/30000);
    await dialog.getByLabel('Authenticator code',{exact:true}).fill(totp(setup.secret,setupStep));
    const confirmation=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/auth/2fa/confirm'&&r.ok());
    await dialog.getByRole('button',{name:'Verify and enable',exact:true}).click();
    const codes=(await (await confirmation).json()).recoveryCodes;
    assert.equal(codes.length,10);
    await dialog.getByRole('button',{name:'I saved my codes',exact:true}).click();
    assert.equal((await (await context.request.get(base+'/api/auth/2fa')).json()).enabled,true);
    await context.request.post(base+'/api/auth/signout',{data:{}});
    await page.goto(base+'/account/signin');
    async function firstFactor(){
      await page.getByLabel('Email',{exact:true}).fill(fixture.username);
      await page.getByLabel('Password',{exact:true}).fill(fixture.password);
      await page.getByRole('button',{name:'Sign in',exact:true}).click();
      await page.getByRole('heading',{name:'Verify your identity'}).waitFor();
      assert.notEqual((await context.request.get(base+'/api/auth/me')).status(),200);
    }
    await firstFactor();
    const step=Math.floor(Date.now()/30000);
    const accepted=new Set([-1,0,1].map(n=>totp(setup.secret,step+n)));
    const bad=accepted.has('000000')?'111111':'000000';
    await page.getByLabel('Authenticator code',{exact:true}).fill(bad);
    await page.getByRole('button',{name:'Verify and sign in',exact:true}).click();
    await page.getByRole('alert').waitFor();
    assert.notEqual((await context.request.get(base+'/api/auth/me')).status(),200);
    const loginStep=Math.max(Math.floor(Date.now()/30000),setupStep+1);
    await page.getByLabel('Authenticator code',{exact:true}).fill(totp(setup.secret,loginStep));
    await page.getByRole('button',{name:'Verify and sign in',exact:true}).click();
    await page.waitForURL(url=>url.pathname==='/home');
    assert.equal((await context.request.get(base+'/api/auth/me')).status(),200);
    await context.request.post(base+'/api/auth/signout',{data:{}});
    await page.goto(base+'/account/signin');
    await firstFactor();
    await page.getByRole('button',{name:'Use a recovery code',exact:true}).click();
    await page.getByLabel('Recovery code',{exact:true}).fill(codes[0]);
    await page.getByRole('button',{name:'Verify and sign in',exact:true}).click();
    await page.waitForURL(url=>url.pathname==='/home');
    assert.equal((await context.request.get(base+'/api/auth/me')).status(),200);
    const status=await (await context.request.get(base+'/api/auth/2fa')).json();
    assert.equal(status.recoveryCodesRemaining,9);
    await page.screenshot({path:'/tmp/ph-totp-real-browser.png'});
    await context.close();
    console.log('PASS scanned actual QR, encrypted enrollment, password alone unauthenticated, bad OTP denied, real TOTP login and one-use recovery login');
  }finally{
    await browser.close();
    for(const socket of sockets)socket.destroy();
    proxy.closeAllConnections();await new Promise(resolve=>proxy.close(resolve));
    await fs.writeFile(directory+'/done','done');
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
