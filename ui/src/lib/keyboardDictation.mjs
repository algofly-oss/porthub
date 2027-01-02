import axios from 'axios';

export const ENGLISH_MODEL = 'tinyasr-en';
const preference = 'porthub.keyboard.dictation.location';

export function dictationLocation() {
  try { return localStorage.getItem(preference) === 'server' ? 'server' : 'browser'; }
  catch { return 'browser'; }
}

export function saveDictationLocation(location) {
  try { localStorage.setItem(preference, location); } catch { /* Session only. */ }
}

export function terminalDictationLine(text) {
  // Keep the paste on one line. Only the user can press Enter.
  const line = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ');
  // TinyASR marks pauses even within a segment. Keep dots inside shell
  // expressions (main...dev), paths and quoted literals.
  return line.replace(/(^|[\p{L}\p{N}\s])(?:\.{3,}|…+|\. +\. +\.)(?=\s|$)/gu,
    (_, before) => before.trim()).trim();
}

// Both dictation surfaces retain the original bytes for a single server retry.
export async function transcribeSegment(bytes, settings, client, signal) {
  const local = client ? await client.recognize(bytes) : null;
  if (local !== null) return {text: local, route: 'Browser'};

  const query = new URLSearchParams({
    language: settings.language === 'hinglish' ? 'hi' : settings.language,
    romanize: String(['en', 'hinglish'].includes(settings.language)),
    translate: String(settings.translate),
    model: settings.model,
  });
  const {data} = await axios.post('/api/keyboard/speech/transcribe?' + query, bytes, {
    headers: {'Content-Type': 'application/octet-stream'}, timeout: 180000, signal,
  });
  return {text: data.text, route: settings.useBrowser ? 'Server fallback' : 'Server'};
}

// Each recorder serializes its own segments before calling the worker.
export class BrowserDictation {
  constructor() {
    this.worker = null;
    this.job = null;
    this.loading = null;
    this.cooldown = 0;
  }

  prepare() {
    if (this.loading || Date.now() < this.cooldown) return;
    try {
      if (!globalThis.WebAssembly || !globalThis.Worker) throw Error('Unsupported browser');
      const worker = new Worker('/keyboard-tinyasr.js?v=1');
      this.worker = worker;
      worker.onerror = worker.onmessageerror = () => { if (worker === this.worker) this.fail(); };
      worker.onmessage = ({data}) => {
        if (worker !== this.worker) return;
        if (!this.job || data?.type !== this.job.expected) return this.fail();
        if (data.type === 'result' && typeof data.text !== 'string') return this.fail();
        this.job.resolve(data.text);
      };
      this.loading = this.request({type: 'load'}, 90000);
      // Warming up during microphone capture can fail before the first pause.
      this.loading.then(() => this.releaseWhenIdle(), () => {});
    } catch {
      this.fail();
    }
  }

  request(message, timeout) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.fail(), timeout);
      this.job = {
        expected: message.type === 'load' ? 'ready' : 'result',
        resolve: value => { clearTimeout(timer); this.job = null; resolve(value); },
        reject: error => { clearTimeout(timer); this.job = null; reject(error); },
      };
      try { this.worker.postMessage(message); } catch { this.fail(); }
    });
  }

  releaseWhenIdle() {
    clearTimeout(this.idle);
    this.idle = setTimeout(() => this.dispose(), 60000);
  }

  fail() {
    this.cooldown = Date.now() + 60000;
    this.dispose();
  }

  dispose() {
    clearTimeout(this.idle);
    this.worker?.terminate();
    this.worker = this.loading = null;
    this.job?.reject(Error('Browser dictation unavailable'));
  }

  async recognize(bytes) {
    this.prepare();
    if (!this.loading) return null;
    // Slow first downloads may finish while Core handles the first segment.
    let timer;
    try {
      const ready = await Promise.race([
        this.loading.then(() => true),
        new Promise(resolve => { timer = setTimeout(() => resolve(false), 3000); }),
      ]);
      if (!ready || !this.worker) return null;
      clearTimeout(this.idle);
      const duration = bytes.byteLength / 32; // 16 kHz PCM16, in milliseconds
      const budget = Math.max(1500, Math.min(6000, duration * 0.8));
      return await this.request({type: 'transcribe', bytes}, budget);
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
      if (this.worker) this.releaseWhenIdle();
    }
  }
}
