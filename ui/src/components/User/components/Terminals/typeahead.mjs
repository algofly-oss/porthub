// Only predict appends to a shell prompt after observing literal remote echo.
// This layer never writes to the PTY, the parser, clipboard or scrollback.
export function attachTypeahead(term, signal) {
  const screen = term.element.querySelector(".xterm-screen");
  const ghost = document.createElement("span");
  ghost.dataset.typeahead = "";
  ghost.setAttribute("aria-hidden", "true");
  ghost.style.cssText = "position:absolute;pointer-events:none;user-select:none;white-space:pre;z-index:9;opacity:.85";
  screen.append(ghost);
  let pending = "", confirmed = "", prefix = "", row, timer;
  function reset() {
    clearTimeout(timer);
    pending = confirmed = prefix = ghost.textContent = "";
  }
  function line() {
    const b = term.buffer.active;
    if (b.viewportY !== b.baseY || b.type !== "normal" || term.modes.mouseTrackingMode !== "none" ||
        document.activeElement !== term.textarea || term.hasSelection()) return;
    const text = b.getLine(b.baseY + b.cursorY);
    if (!text || text.isWrapped || text.translateToString(true, b.cursorX)) return;
    return text.translateToString(false, 0, b.cursorX);
  }
  function paint() {
    const b = term.buffer.active;
    if (!prefix || row !== b.baseY + b.cursorY || line() !== prefix + confirmed ||
        b.cursorX + pending.length >= term.cols) return reset();
    if (confirmed.length < 2 || !pending) { ghost.textContent = ""; return; }
    const cell = screen.clientWidth / term.cols;
    Object.assign(ghost.style, {
      left: b.cursorX * cell + "px", top: b.cursorY * screen.clientHeight / term.rows + "px",
      lineHeight: screen.clientHeight / term.rows + "px", fontFamily: term.options.fontFamily,
      fontSize: term.options.fontSize + "px", color: term.options.theme?.foreground || "inherit",
      backgroundColor: term.options.theme?.background || "transparent",
    });
    ghost.textContent = pending;
  }
  const events = [
    term.onKey(({key, domEvent}) => {
      if (!/^[ -~]$/.test(key) || domEvent.ctrlKey || domEvent.metaKey || domEvent.altKey ||
          domEvent.isComposing || pending.length >= 64) return reset();
      if (!prefix) {
        const start = line();
        if (!start || !/[$%#❯➜>] $/.test(start) || /pass(word|phrase)?|secret|token|pin\b|otp/i.test(start)) return;
        prefix = start;
        row = term.buffer.active.baseY + term.buffer.active.cursorY;
      }
      pending += key;
      clearTimeout(timer);
      timer = setTimeout(reset, 2500);
      paint();
    }),
    term.onResize(reset), term.onScroll(reset),
    term.onSelectionChange(reset), term.buffer.onBufferChange(reset),
  ];
  term.textarea.addEventListener("blur", reset, {signal});
  term.element.addEventListener("paste", reset, {capture:true, signal});
  signal.addEventListener("abort", () => {
    reset();
    events.forEach(event => event.dispose());
    ghost.remove();
  }, {once:true});
  // Reconcile against parsed xterm cells, so split or coalesced frames and
  // invisible escape sequences never get counted as echoed keystrokes.
  return () => {
    if (!prefix) return;
    const current = line();
    const expected = prefix + confirmed;
    if (!current?.startsWith(expected)) return reset();
    const echo = current.slice(expected.length);
    if (!echo || !pending.startsWith(echo)) return reset();
    confirmed += echo;
    pending = pending.slice(echo.length);
    paint();
  };
}
