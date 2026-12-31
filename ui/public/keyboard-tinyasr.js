// TinyASR v1 bundle. The worker owns the WASM memory and never uploads audio.
// The API serves the two weights with Content-Encoding: gzip.
const base = '/api/keyboard/speech/tinyasr/v1/';
let engine, model;
const decoder = new TextDecoder();

async function asset(name) {
  const response = await fetch(base + name, {credentials: 'same-origin', mode: 'same-origin'});
  if (!response.ok) throw new Error('Dictation asset unavailable');
  return new Uint8Array(await response.arrayBuffer());
}

function put(bytes) {
  const pointer = engine.tinyasr_alloc(bytes.length);
  new Uint8Array(engine.memory.buffer, pointer, bytes.length).set(bytes);
  return pointer;
}

async function load() {
  const [wasm, english, vad] = await Promise.all(['wasm', 'english', 'vad'].map(asset));
  const {instance} = await WebAssembly.instantiate(wasm, {env: {now: () => performance.now() / 1000}});
  engine = instance.exports;
  const asrPtr = put(english), vadPtr = put(vad), error = engine.tinyasr_alloc(256);
  try {
    model = engine.tinyasr_load(asrPtr, english.length, vadPtr, vad.length, error, 256);
    if (!model) throw new Error('Could not initialize TinyASR');
  } finally {
    engine.tinyasr_dealloc(asrPtr, english.length);
    engine.tinyasr_dealloc(vadPtr, vad.length);
    engine.tinyasr_dealloc(error, 256);
  }
}

function transcribe(bytes) {
  const pcm = new Int16Array(bytes);
  const language = put(new Uint8Array([101, 110, 0])); // "en" + NUL
  const error = engine.tinyasr_alloc(256);
  const file = engine.tinyasr_file_new(model, language, 1, error, 256);
  engine.tinyasr_dealloc(language, 3);
  engine.tinyasr_dealloc(error, 256);
  if (!file) throw new Error('Could not start English dictation');
  const audio = engine.tinyasr_alloc(pcm.length * 4);
  try {
    const samples = new Float32Array(engine.memory.buffer, audio, pcm.length);
    for (let i = 0; i < pcm.length; i++) samples[i] = pcm[i] / 32768;
    engine.tinyasr_file_push(file, audio, samples.length);
    engine.tinyasr_file_finish(file);
    let text = '';
    for (let ptr; (ptr = engine.tinyasr_file_next(file));) {
      const memory = new Uint8Array(engine.memory.buffer);
      const end = memory.indexOf(0, ptr);
      if (end < 0) throw new Error('Invalid TinyASR output');
      for (const word of JSON.parse(decoder.decode(memory.subarray(ptr, end)))) {
        if (text && !word.join) text += ' ';
        text += word.text;
      }
    }
    return text.trim();
  } finally {
    engine.tinyasr_dealloc(audio, pcm.length * 4);
    engine.tinyasr_file_free(file);
  }
}

self.onmessage = async ({data}) => {
  try {
    if (data.type === 'load') {
      await load();
      self.postMessage({type: 'ready'});
    } else {
      self.postMessage({type: 'result', text: transcribe(data.bytes)});
    }
  } catch {
    self.postMessage({type: 'error'});
  }
};
