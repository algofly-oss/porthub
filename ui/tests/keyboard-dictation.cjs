const assert = require('node:assert/strict');
const {launchBrowser,waitForWorkspaceLayout} = require('./browser.cjs');
const {createKeyboardFixture} = require('./keyboard-local-fixture.cjs');

async function check(browser, mode) {
  const fixture = await createKeyboardFixture(browser, {width:402,height:874}, {microphoneLayout:'portrait'});
  const {page,context} = fixture;
  let workers = 0;
  const uploads = [];
  try {
    await context.route('**/api/keyboard/speech', route => route.fulfill({json:{
      settings:{enabled:true, model:'tinyasr-en', engine:'cpu'},
      models:[{id:'tinyasr-en', installed:true, languages:['en']}],
    }}));
    await context.route('**/keyboard-tinyasr.js*', route => {
      workers++;
      return route.fulfill({contentType:'text/javascript', body:`
        onmessage = ({data}) => {
          if (data.type === 'load') postMessage({type:'ready'});
          else setTimeout(() => postMessage({type:'result',text:'Browser transcript'}), ${mode==='slow'?4000:1});
        };`});
    });
    await context.route('**/api/keyboard/speech/transcribe*', route => {
      const request = route.request();
      uploads.push({query:new URL(request.url()).searchParams, pcm:request.postDataBuffer()});
      return route.fulfill({json:{text:'Server transcript'}});
    });
    const url = (process.env.REVIEW_ORIGIN || 'http://127.0.0.1:8323') + '/home?view=keyboard';
    await page.goto(url);
    page.setDefaultTimeout(7000);
    await waitForWorkspaceLayout(page);
    const button = name => page.getByRole('button',{name,exact:true});
    const settings = async () => {
      await button('VKeyboard settings').click();
      await page.getByRole('tab',{name:'General',exact:true}).click();
    };
    await settings();
    const useBrowser = page.getByRole('switch',{name:'Use browser for dictation'});
    assert.equal(await useBrowser.isChecked(),true);
    if (mode === 'server') {
      await useBrowser.uncheck();
      await page.reload();
      await waitForWorkspaceLayout(page);
      await settings();
      assert.equal(await useBrowser.isChecked(),false);
    }
    await button('Close VKeyboard settings').click();
    await button('Start dictation').click();
    await button('Stop recording').waitFor();
    if (mode === 'browser') {
      await page.evaluate(() => {
        Object.defineProperty(document,'hidden',{configurable:true,value:true});
        document.dispatchEvent(new Event('visibilitychange'));
      });
      await button('Stop recording').waitFor();
      await page.evaluate(() => {
        delete document.hidden;
        document.dispatchEvent(new Event('visibilitychange'));
      });
      await button('Terminals').click();
      await button('Stop VKeyboard recording').waitFor();
    }
    await fixture.feed(.08);
    await fixture.feed(0);
    if (mode === 'browser') {
      await button('Stop VKeyboard recording').click();
      await button('More navigation').click();
      await button('VKeyboard').click();
      assert.equal(await page.evaluate(()=>window.fixtureMicrophoneRequests),1);
    } else await button('Stop recording').click();
    const text = mode === 'browser' ? 'Browser transcript' : 'Server transcript';
    await page.getByLabel('Recognized text',{exact:true}).getByText(text,{exact:false}).waitFor();
    assert.equal(workers, mode === 'server' ? 0 : 1);
    assert.equal(uploads.length, mode === 'browser' ? 0 : 1);
    if (uploads.length) {
      assert.equal(uploads[0].query.get('model'),'tinyasr-en');
      assert.equal(uploads[0].query.get('language'),'en');
      assert.equal(uploads[0].pcm.length,48000);
    }
    assert.deepEqual(fixture.errors,[]);
    console.log('PASS dictation',mode);
  } finally { await fixture.close(); }
}

(async () => {
  const browser = await launchBrowser();
  try {
    for (const mode of ['browser','server','slow']) await check(browser, mode);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode=1; });
