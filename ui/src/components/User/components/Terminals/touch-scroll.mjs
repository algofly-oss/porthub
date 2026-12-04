// Route one-finger swipes to the terminal. Leave taps, long-press selection and
// multi-touch gestures alone. Never synthesize printable input or shell commands.
export function attachTouchScroll(term, element, { signal, canControl = true, scrollTmux = async () => false, activity = () => {} } = {}) {
  const previousTouchAction = element.style.touchAction;
  element.style.touchAction = "pinch-zoom";
  let touch = null, pending = 0, busy = false, timer;
  let tmux = null, checkedAt = 0;
  const lineHeight = () => Math.max(10, (term.element?.querySelector(".xterm-screen")?.getBoundingClientRect().height || term.rows * 18) / term.rows);
  const wheel = (lines, point) => {
    if (!canControl || (term.modes.mouseTrackingMode === "none" && term.buffer.active.type === "normal")) { term.scrollLines(lines); return; }
    const surface = term.element?.querySelector(".xterm-screen") || element;
    surface.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true,
      deltaY: lines * lineHeight(), deltaMode: 0, clientX: point.x, clientY: point.y }));
  };
  let point = { x: 0, y: 0 };
  async function flush() {
    if (busy || signal?.aborted || !pending) return;
    busy = true;
    const lines = Math.max(-120, Math.min(120, pending)); pending -= lines;
    try {
      if (canControl && term.modes.mouseTrackingMode === "none" && (tmux !== false || Date.now() - checkedAt > 5000)) {
        // Explicit server-side history control also works with tmux mouse=off.
        const handled = await scrollTmux(lines);
        tmux = handled; checkedAt = Date.now();
        if (!handled && !signal?.aborted) wheel(lines, point);
      } else wheel(lines, point);
    } catch { /* Preserve the current screen on failed remote history requests. */ }
    finally { busy = false; if (!signal?.aborted && pending) timer = setTimeout(flush, 35); }
  }
  element.addEventListener("touchstart", event => {
    if (event.touches.length !== 1 || event.target.closest?.("button,a,input,select,[role=menu]")) { touch = null; return; }
    const p = event.touches[0];
    touch = { x: p.clientX, y: p.clientY, last: p.clientY, remainder: 0, moving: false, started: Date.now() };
  }, { signal, passive: true, capture: true });
  element.addEventListener("touchmove", event => {
    if (!touch || event.touches.length !== 1 || term.hasSelection()) return;
    const p = event.touches[0];
    if (!touch.moving) {
      if (Date.now() - touch.started > 450) { touch = null; return; }
      if (Math.abs(p.clientY - touch.y) < 8 || Math.abs(p.clientX - touch.x) > Math.abs(p.clientY - touch.y)) return;
      touch.moving = true;
    }
    event.preventDefault(); event.stopImmediatePropagation(); activity();
    point = { x: p.clientX, y: p.clientY };
    touch.remainder += touch.last - p.clientY; touch.last = p.clientY;
    const lines = Math.trunc(touch.remainder / lineHeight());
    touch.remainder -= lines * lineHeight(); pending += lines;
    clearTimeout(timer); timer = setTimeout(flush, 25);
  }, { signal, passive: false, capture: true });
  const end = () => { touch = null; void flush(); };
  element.addEventListener("touchend", end, { signal, passive: true, capture: true });
  element.addEventListener("touchcancel", () => { touch = null; pending = 0; }, { signal, passive: true, capture: true });
  signal?.addEventListener("abort", () => { clearTimeout(timer); pending = 0; element.style.touchAction = previousTouchAction; }, { once: true });
}
