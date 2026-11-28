const LIMIT = 1024 * 1024;
const GESTURE_WINDOW = 2000;

export function decodeClipboardOSC(data) {
  if (data.length > 4 * Math.ceil(LIMIT / 3) + 3) return null;
  const separator = data.indexOf(";");
  if (separator < 0 || !["", "c", "p"].includes(data.slice(0, separator))) return null;
  const encoded = data.slice(separator + 1);
  if (!encoded || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return null;
  try {
    const bytes = atob(encoded);
    if (bytes.length > LIMIT) return null;
    return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(bytes, c => c.charCodeAt(0)));
  } catch { return null; }
}

export async function writeTerminalClipboard(text) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* Try the browser's user-initiated copy path. */ }
  let copied = false;
  const copy = event => {
    if (!event.clipboardData) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    event.clipboardData.setData("text/plain", text);
    copied = true;
  };
  document.addEventListener("copy", copy, true);
  try { return document.execCommand("copy") && copied; }
  catch { return false; }
  finally { document.removeEventListener("copy", copy, true); }
}

export function attachTerminalClipboard(term, element, onDenied) {
  let drag, selectionChanged = false, gestureUntil = 0, timer, disposed = false;
  const listeners = new AbortController();
  const capture = { signal: listeners.signal, capture: true };
  async function copy(text) {
    if (!text || disposed) return;
    const ok = await writeTerminalClipboard(text);
    if (!disposed) onDenied(ok ? null : text);
  }
  element.addEventListener("pointerdown", event => {
    gestureUntil = 0;
    selectionChanged = false;
    if (event.isTrusted && event.button === 0)
      drag = { id: event.pointerId, x: event.clientX, y: event.clientY };
  }, capture);
  element.addEventListener("mousedown", event => {
    if (event.isTrusted && event.button === 0 && event.detail >= 2)
      gestureUntil = performance.now() + GESTURE_WINDOW;
  }, capture);
  window.addEventListener("pointerup", event => {
    if (drag?.id !== event.pointerId) return;
    if (event.isTrusted && Math.hypot(event.clientX - drag.x, event.clientY - drag.y) >= 3)
      gestureUntil = performance.now() + GESTURE_WINDOW;
    drag = null;
    if (selectionChanged) scheduleSelection();
  }, capture);
  window.addEventListener("pointercancel", () => { drag = null; gestureUntil = 0; }, capture);
  element.addEventListener("keydown", event => {
    if (event.isTrusted && !event.isComposing && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "c")
      gestureUntil = performance.now() + GESTURE_WINDOW;
  }, capture);
  function scheduleSelection() {
    clearTimeout(timer);
    if (!drag && term.hasSelection())
      timer = setTimeout(() => copy(term.getSelection()), 80);
  }
  const selection = term.onSelectionChange(() => {
    selectionChanged = true;
    scheduleSelection();
  });
  const osc = term.parser.registerOscHandler(52, data => {
    if (gestureUntil > performance.now() && document.hasFocus() && element.contains(document.activeElement)) {
      const text = decodeClipboardOSC(data);
      if (text !== null) {
        gestureUntil = 0;
        clearTimeout(timer);
        void copy(text);
      }
    }
    return true;
  });
  return () => {
    disposed = true;
    clearTimeout(timer);
    listeners.abort();
    selection.dispose();
    osc.dispose();
  };
}
