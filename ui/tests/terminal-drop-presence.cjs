const assert = require('node:assert/strict');
async function checkPresence(page, stream, ownId, capture) {
  const badge = page.locator('[data-terminal-typing]');
  stream.send(JSON.stringify({ type: 'typing', participantId: 'other-viewer', name: 'Sam' }));
  await badge.waitFor({ state: 'visible' });
  assert.equal(await badge.textContent(), 'Sam');
  const geometry = await badge.evaluate(el => {
    const css = getComputedStyle(el), r = el.getBoundingClientRect();
    return { pointer: css.pointerEvents, select: css.userSelect, hit: document.elementFromPoint(r.x + 2, r.y + 2) === el,
      inside: r.x >= 0 && r.right <= innerWidth && r.y >= 0 && r.bottom <= innerHeight, tabIndex: el.tabIndex };
  });
  assert.deepEqual(geometry, { pointer: 'none', select: 'none', hit: false, inside: true, tabIndex: -1 });
  await badge.evaluate(el => new Promise(resolve => {
    const check = () => getComputedStyle(el).opacity === '1' ? resolve() : requestAnimationFrame(check); check();
  }));
  await capture(page, 'typing-name');
  stream.send(JSON.stringify({ type: 'typing', participantId: ownId, name: 'Me' }));
  await badge.waitFor({ state: 'hidden' });
  stream.send(JSON.stringify({ type: 'typing', participantId: 'other-viewer', name: 'Sam' }));
  await badge.waitFor({ state: 'visible' });
  await badge.waitFor({ state: 'hidden', timeout: 3500 });
}
async function checkDrops(page, endpoint, inputText, canWrite, capture, token) {
  let concurrent = 0, peak = 0, begins = 0, finishes = 0, cancels = 0, attachment = false, slow = false;
  const chunks = new Map();
  await page.route('**' + endpoint + '?*', async route => {
    const req = route.request(), query = new URL(req.url()).searchParams;
    if (token) assert.equal(req.headers().authorization, 'Bearer ' + token);
    switch (query.get('action')) {
      case 'begin':
        begins++; attachment = req.postDataJSON().name === 'shot.png'; chunks.clear();
        return route.fulfill({ json: { id: 'upload-test', chunkSize: 1024 * 1024, parallel: 4, directory: '/home/test/project', attachment, application: attachment ? 'codex' : null } });
      case 'chunk':
        concurrent++; peak = Math.max(peak, concurrent);
        chunks.set(Number(query.get('part')), req.postDataBuffer());
        await new Promise(resolve => setTimeout(resolve, slow ? 1000 : 150));
        concurrent--;
        return route.fulfill({ json: { accepted: true } }).catch(() => {});
      case 'finish':
        finishes++;
        return route.fulfill({ json: { path: attachment ? '/tmp/.porthub-paste-test/shot.png' : '/home/test/project/data.bin', attach: attachment, temporary: attachment } });
      case 'cancel': cancels++; return route.fulfill({ json: { cancelled: true } });
      default: throw Error('Unexpected upload action');
    }
  });
  const drop = (name, size) => page.locator('.xterm-screen').evaluate((el, {name, size}) => {
    const transfer = new DataTransfer();
    const bytes = new Uint8Array(size); for (let n = 0; n < size; n++) bytes[n] = n % 251;
    transfer.items.add(new File([bytes], name));
    el.dispatchEvent(new DragEvent('drop', { dataTransfer: transfer, bubbles: true, cancelable: true }));
  }, {name, size});
  const panel = page.locator('[data-terminal-upload]');
  const before = inputText();
  await drop('data.bin', 4 * 1024 * 1024 + 123);
  if (!canWrite) {
    await panel.getByText('Write access is required to upload files.').waitFor();
    assert.equal(begins, 0); assert.equal(inputText(), before); return;
  }
  await page.getByRole('progressbar', { name: 'File upload progress' }).waitFor();
  await capture(page, 'file-upload-progress');
  await panel.getByText('Upload complete', { exact: true }).waitFor();
  assert.equal(peak, 4, 'Four upload requests run concurrently');
  assert.equal(finishes, 1);
  const data = Buffer.concat([...chunks].sort((a,b) => a[0]-b[0]).map(([,v]) => v));
  assert.equal(data.length, 4 * 1024 * 1024 + 123);
  for (let n = 0; n < data.length; n++) assert.equal(data[n], n % 251);
  assert.equal(inputText(), before, 'Normal uploads do not insert commands or paths');
  await drop('shot.png', 123);
  await page.waitForFunction(() => document.querySelector('[data-terminal-upload]')?.textContent.includes('Upload complete'));
  await page.waitForTimeout(100);
  assert(inputText().includes('/tmp/.porthub-paste-test/shot.png'), 'Recognized coding sessions receive the image attachment');
  slow = true;
  await drop('cancel.bin', 4 * 1024 * 1024 + 123);
  await page.waitForTimeout(100);
  await panel.getByRole('button', {name:'Cancel', exact:true}).click();
  await panel.getByText('Upload cancelled', {exact:true}).waitFor();
  await page.waitForTimeout(1200);
  assert.equal(cancels, 1); assert.equal(finishes, 2, 'Cancelled upload is never finalized');
  await panel.getByRole('button', {name:'Dismiss', exact:true}).click();
}
module.exports = { checkPresence, checkDrops };
