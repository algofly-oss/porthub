// Touch gestures already provide motion and inertia. Animating each row a
// second time makes the viewport trail the finger or lose successive deltas.
export function terminalScrollDuration() {
  return window.matchMedia("(pointer: coarse), (prefers-reduced-motion: reduce)").matches ? 0 : 80;
}

// Route one-finger swipes to the terminal. Leave taps, long-press selection and
// multi-touch gestures alone. Never synthesize printable input or shell commands.
export function attachTouchScroll(term, element, { signal, canControl = true, scrollTmux, activity = () => {} } = {}) {
  const writable = typeof canControl === "function" ? canControl : () => canControl;
  const previousTouchAction = element.style.touchAction;
  element.style.touchAction = "pinch-zoom";
  let touch = null, pending = 0, busy = false, momentum = 0, generation = 0;
  let unavailableBuffer = null, checkedAt = 0;
  let point = { x: 0, y: 0 };
  function wheel(lines) {
    if (!writable() || (term.modes.mouseTrackingMode === "none" && term.buffer.active.type === "normal")) {
      term.scrollLines(lines);
      return;
    }
    const surface = term.element?.querySelector(".xterm-screen") || element;
    // xterm emits at most one report per wheel event. Pixel deltas also go
    // through its trackpad acceleration, which discards small touch movements.
    const deltaY = Math.sign(lines);
    for (let i = 0; i < Math.abs(lines); i++) {
      surface.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true,
        deltaMode: WheelEvent.DOM_DELTA_LINE, deltaY, clientX: point.x, clientY: point.y }));
    }
  }
  function stop() {
    generation++;
    cancelAnimationFrame(momentum);
    momentum = pending = 0;
    touch = null;
  }
  function needsRemote(buffer) {
    return scrollTmux && writable() && term.modes.mouseTrackingMode === "none" &&
      !(buffer.type === "normal" && buffer.baseY > 0) &&
      !(buffer === unavailableBuffer && performance.now() - checkedAt < 5000);
  }
  async function flush() {
    if (!pending || signal?.aborted) return;
    const buffer = term.buffer.active;
    if (!needsRemote(buffer)) {
      const lines = pending;
      pending = 0;
      wheel(lines);
      return;
    }
    if (busy) return;
    busy = true;
    const gesture = generation;
    const lines = pending;
    pending = 0;
    try {
      const handled = await scrollTmux(lines);
      if (gesture === generation && buffer === term.buffer.active && !signal?.aborted) {
        unavailableBuffer = handled ? null : buffer;
        checkedAt = performance.now();
        if (!handled && term.modes.mouseTrackingMode === "none") wheel(lines);
      }
    } catch { /* Preserve the current screen on failed remote history requests. */ }
    finally { busy = false; if (pending) void flush(); }
  }
  function move(state, pixels) {
    state.position += pixels;
    const row = Math.round(state.position / state.lineHeight);
    const lines = row - state.row;
    if (!lines) return;
    state.row = row;
    // Keep one bounded remote delta while a request is in flight. Local
    // history and mouse-aware apps can consume each touch event immediately.
    pending = Math.max(-120, Math.min(120, pending + lines));
    void flush();
  }
  const bufferChange = term.buffer.onBufferChange(() => {
    unavailableBuffer = null;
    stop();
  });
  element.addEventListener("touchstart", event => {
    stop();
    if (event.touches.length !== 1 || event.target.closest?.("button,a,input,select,[role=menu]")) { touch = null; return; }
    const p = event.touches[0];
    const screen = term.element?.querySelector(".xterm-screen")?.getBoundingClientRect();
    const lineHeight = Math.max(1, (screen?.height || term.rows * 18) / term.rows);
    touch = { x: p.clientX, y: p.clientY, last: p.clientY, position: 0, row: 0, lineHeight, moving: false, started: Date.now(), at: performance.now(), velocity: 0 };
  }, { signal, passive: true, capture: true });
  element.addEventListener("touchmove", event => {
    if (!touch || event.touches.length !== 1 || term.hasSelection()) return;
    const p = event.touches[0];
    if (!touch.moving) {
      if (Date.now() - touch.started > 450) { touch = null; return; }
      if (Math.abs(p.clientY - touch.y) < 4 || Math.abs(p.clientX - touch.x) > Math.abs(p.clientY - touch.y)) return;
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
  signal?.addEventListener("abort", () => { bufferChange.dispose(); stop(); element.style.touchAction = previousTouchAction; }, { once: true });
}
