// Route one-finger swipes to the terminal. Leave taps, long-press selection and
// multi-touch gestures alone. Never synthesize printable input or shell commands.
export function attachTouchScroll(term, element, { signal, canControl = true, scrollTmux, activity = () => {} } = {}) {
  const writable = typeof canControl === "function" ? canControl : () => canControl;
  const previousTouchAction = element.style.touchAction;
  element.style.touchAction = "pinch-zoom";
  let touch = null, pending = 0, busy = false, frame = 0, momentum = 0, generation = 0;
  let tmux = null, checkedAt = 0;
  const lineHeight = () => Math.max(10, (term.element?.querySelector(".xterm-screen")?.getBoundingClientRect().height || term.rows * 18) / term.rows);
  const wheel = (lines, point) => {
    if (!writable() || (term.modes.mouseTrackingMode === "none" && term.buffer.active.type === "normal")) { term.scrollLines(lines); return; }
    const surface = term.element?.querySelector(".xterm-screen") || element;
    surface.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true,
      deltaY: lines * lineHeight(), deltaMode: 0, clientX: point.x, clientY: point.y }));
  };
  let point = { x: 0, y: 0 };
  function schedule() {
    if (!frame && !busy && pending) frame = requestAnimationFrame(() => { frame = 0; void flush(); });
  }
  function stop() {
    generation++;
    cancelAnimationFrame(momentum);
    cancelAnimationFrame(frame);
    momentum = frame = pending = 0;
    touch = null;
  }
  function move(state, pixels) {
    const height = lineHeight();
    state.remainder += pixels;
    const lines = Math.trunc(state.remainder / height);
    state.remainder -= lines * height;
    pending += lines;
    schedule();
  }
  async function flush() {
    if (busy || signal?.aborted || !pending) return;
    busy = true;
    const gesture = generation;
    const lines = Math.max(-120, Math.min(120, pending)); pending -= lines;
    try {
      const localHistory = term.buffer.active.type === "normal" && term.buffer.active.baseY > 0;
      if (scrollTmux && writable() && !localHistory && term.modes.mouseTrackingMode === "none" && (tmux !== false || Date.now() - checkedAt > 5000)) {
        // Explicit server-side history control also works with tmux mouse=off.
        const handled = await scrollTmux(lines);
        tmux = handled; checkedAt = Date.now();
        if (!handled && gesture === generation && !signal?.aborted) wheel(lines, point);
      } else wheel(lines, point);
    } catch { /* Preserve the current screen on failed remote history requests. */ }
    finally { busy = false; if (!signal?.aborted) schedule(); }
  }
  element.addEventListener("touchstart", event => {
    stop();
    if (event.touches.length !== 1 || event.target.closest?.("button,a,input,select,[role=menu]")) { touch = null; return; }
    const p = event.touches[0];
    touch = { x: p.clientX, y: p.clientY, last: p.clientY, remainder: 0, moving: false, started: Date.now(), at: performance.now(), velocity: 0 };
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
    const now = performance.now();
    const pixels = touch.last - p.clientY;
    const elapsed = Math.max(8, now - touch.at);
    const speed = Math.max(-3, Math.min(3, pixels / elapsed));
    touch.velocity = elapsed > 100 ? speed : 0.6 * speed + 0.4 * touch.velocity;
    touch.at = now;
    touch.last = p.clientY;
    move(touch, pixels);
  }, { signal, passive: false, capture: true });
  element.addEventListener("touchend", () => {
    const swipe = touch;
    touch = null;
    if (!swipe?.moving || performance.now() - swipe.at > 90 ||
        window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const buffer = term.buffer.active;
    const tracking = term.modes.mouseTrackingMode;
    let last = performance.now();
    function coast(now) {
      const elapsed = now - last;
      if (term.buffer.active !== buffer || term.modes.mouseTrackingMode !== tracking || elapsed > 100 || Math.abs(swipe.velocity) < 0.06) return;
      last = now;
      swipe.velocity *= Math.exp(-elapsed / 190);
      move(swipe, swipe.velocity * elapsed);
      momentum = requestAnimationFrame(coast);
    }
    momentum = requestAnimationFrame(coast);
  }, { signal, passive: true, capture: true });
  element.addEventListener("touchcancel", stop, { signal, passive: true, capture: true });
  document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); }, { signal });
  document.addEventListener("touchstart", event => {
    if (!element.contains(event.target)) stop();
  }, { signal, passive: true, capture: true });
  element.addEventListener("keydown", stop, { signal, capture: true });
  signal?.addEventListener("abort", () => { stop(); element.style.touchAction = previousTouchAction; }, { once: true });
}
