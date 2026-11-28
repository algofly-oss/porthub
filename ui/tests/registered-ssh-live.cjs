// Real SSH/API fixture. Only unrelated dashboard/account inventory is simulated.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const {launchBrowser} = require('./browser.cjs');

(async () => {
  const fixture = JSON.parse(await fs.readFile(process.env.PORTHUB_SSH_BROWSER_FIXTURE_DIR + '/fixture.json', 'utf8'));
  const ui = new URL(process.env.PORTHUB_TEST_UI_URL);
  const api = new URL(fixture.baseUrl);
  assert(['localhost', '127.0.0.1'].includes(ui.hostname));
  assert(['localhost', '127.0.0.1'].includes(api.hostname));
  const sshPath = path => path.startsWith('/api/ssh-sessions') || path.startsWith('/api/ssh-hosts') || path.startsWith('/api/ssh-groups');
  const proxy = http.createServer((req, res) => {
    const target = sshPath(req.url) ? api : ui;
    const upstream = http.request({hostname:target.hostname, port:target.port, method:req.method, path:req.url, headers:req.headers}, reply => {
      res.writeHead(reply.statusCode, reply.headers); reply.pipe(res);
    });
    upstream.on('error', () => {res.writeHead(502); res.end();});
    req.pipe(upstream);
  });
  const sockets = new Set();
  proxy.on('connection', socket => {sockets.add(socket); socket.on('close', () => sockets.delete(socket));});
  proxy.on('upgrade', (req, socket, head) => {
    const target = sshPath(req.url) ? api : ui;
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
  const browser = await launchBrowser();
  try {
    const context = await browser.newContext({viewport:{width:1440,height:900},serviceWorkers:'block'});
    await context.addCookies([{name:fixture.cookieName || 'porthub_session',value:fixture.token,url:base}]);
    const page = await context.newPage();
    const {makeDemoData, handleDemoRequest} = await import('../src/shared/demo/data.mjs');
    const state = makeDemoData();
    const machine = {_id:fixture.machineId,name:'SSH fixture',is_active:true,ssh_terminal_state:'ready'};
    await page.route('**/api/**', async route => {
      const req = route.request(), path = new URL(req.url()).pathname;
      if (sshPath(path)) return route.continue();
      let body;
      if (path === '/api/inventory/machines') body={data:[machine],pagination:{pages:1,page:1,total:1}};
      else {try {body=handleDemoRequest(state, req.method().toLowerCase(), req.url(), req.postDataJSON()||{});} catch {body={};}}
      await route.fulfill({contentType:'application/json',body:JSON.stringify(body)});
    });
    await page.route('**/socket.io/**', route => route.abort());
    await page.goto(base+'/home?view=terminals');
    await page.getByRole('button',{name:/^(New|Add) host$/}).click();
    await page.getByRole('button',{name:'Use a custom address',exact:true}).click();
    const dialog=page.getByRole('dialog');
    await dialog.getByLabel('Host name',{exact:true}).fill('SSH fixture');
    const destination=dialog.getByRole('group',{name:'Destination',exact:true});
    await destination.getByLabel('Address',{exact:true}).fill(fixture.address);
    await page.getByRole('option',{name:new RegExp(fixture.address.replaceAll('.', '\\.'))}).first().click();
    await destination.getByLabel('Username',{exact:true}).fill(fixture.username);
    await destination.getByLabel('Password',{exact:true}).fill(fixture.password);
    await destination.getByLabel('Port',{exact:true}).fill(String(fixture.sshPort || 22));
    await dialog.getByRole('button',{name:'Add host',exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    const saved=await context.request.get(base+'/api/ssh-hosts');
    const profile=(await saved.json()).hosts[0];
    assert(profile && !('password' in profile) && !('privateKey' in profile));
    await page.getByRole('button',{name:'Host actions'}).click();
    await page.getByRole('menuitem',{name:'New group'}).click();
    await page.getByLabel('Group name').fill('Fixture group');
    await page.getByRole('button',{name:'Save group'}).click();
    await page.getByRole('button',{name:'Move SSH fixture to group'}).click();
    await page.getByRole('dialog',{name:'Move SSH fixture'}).getByRole('button',{name:'Fixture group',exact:true}).click();
    await page.getByRole('dialog',{name:'Move SSH fixture'}).waitFor({state:'hidden'});
    await page.reload();
    await page.getByRole('button',{name:'Open group Fixture group'}).click();
    await page.getByRole('button',{name:'Connect to SSH fixture',exact:true}).click();
    await page.getByRole('button',{name:'Trust and connect'}).click();
    const terminal=page.locator('.xterm-helper-textarea').first();
    await terminal.waitFor({state:'attached'});
    await page.waitForFunction(() => document.querySelector('.xterm-rows')?.textContent.includes('$'));
    const marker='ph_refresh_'+Date.now();
    await terminal.focus();
    await page.keyboard.type(`export PH_REFRESH_TEST=${marker}; printf 'READY_%s\\n' "$PH_REFRESH_TEST"`);
    await page.keyboard.press('Enter');
    await page.waitForFunction(marker => document.querySelector('.xterm-rows')?.textContent.includes('READY_'+marker), marker);
    const before=await context.request.get(base+'/api/ssh-sessions');
    const session=(await before.json()).sessions[0];
    assert(session?.id);
    await page.reload();
    await page.waitForFunction(marker => document.querySelector('.xterm-rows')?.textContent.includes('READY_'+marker), marker);
    await page.locator('.xterm-helper-textarea').first().focus();
    await page.keyboard.type('printf "AFTER_%s\\n" "$PH_REFRESH_TEST"');
    await page.keyboard.press('Enter');
    await page.waitForFunction(marker => document.querySelector('.xterm-rows')?.textContent.includes('AFTER_'+marker), marker);
    const after=await context.request.get(base+'/api/ssh-sessions');
    assert.deepEqual((await after.json()).sessions.map(s=>s.id), [session.id]);
    await page.screenshot({path:'/tmp/ph-registered-ssh-live.png'});
    await page.getByRole('button',{name:'Close SSH fixture session'}).click();
    await page.getByRole('button',{name:'End session',exact:true}).click();
    await page.getByRole('dialog',{name:'Close terminal session?'}).waitFor({state:'hidden'});
    const closed=await context.request.get(base+'/api/ssh-sessions');
    assert.deepEqual((await closed.json()).sessions, []);
    const catalog=await (await context.request.get(base+'/api/ssh-hosts')).json();
    const folder=catalog.groups.find(group=>group.name==='Fixture group');
    assert(folder && catalog.hosts.find(host=>host.id===profile.id)?.groupId===folder.id);
    assert.equal((await context.request.delete(base+'/api/ssh-hosts/'+profile.id)).status(),204);
    assert.equal((await context.request.delete(base+'/api/ssh-groups/'+folder.id)).status(),204);
    console.log('PASS persistent host group and membership, real encrypted credential save, reverse SSH, host trust, terminal IO, refresh retains same shell and variable, replay, explicit close');
    await context.close();
  } finally {
    await browser.close();
    for (const socket of sockets) socket.destroy();
    proxy.closeAllConnections(); await new Promise(resolve=>proxy.close(resolve));
    await fs.writeFile(process.env.PORTHUB_SSH_BROWSER_FIXTURE_DIR+'/done','done');
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
