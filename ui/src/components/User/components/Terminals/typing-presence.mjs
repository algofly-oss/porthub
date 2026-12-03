// Presence is a separate overlay; it never enters terminal output or scrollback.
export function attachTypingPresence(term, container, signal) {
  const badge = document.createElement("div");
  badge.dataset.terminalTyping = "";
  badge.className = "pointer-events-none select-none absolute z-20 max-w-[10rem] truncate rounded-md bg-control px-2 py-1 text-[11px] leading-4 text-foreground shadow-sm transition-opacity duration-150";
  badge.style.pointerEvents = "none";
  badge.style.userSelect = "none";
  badge.style.webkitUserSelect = "none";
  badge.setAttribute("aria-hidden", "true");
  badge.style.opacity = "0";
  badge.hidden = true;
  container.append(badge);
  let ownId, active = false, timer;
  function position() {
    if (!active || signal.aborted) return;
    const screen = container.querySelector(".xterm-screen");
    if (!screen) return;
    const bounds = container.getBoundingClientRect(), grid = screen.getBoundingClientRect();
    const buffer = term.buffer.active;
    const row = buffer.baseY + buffer.cursorY - buffer.viewportY;
    if (row < 0 || row >= term.rows) { badge.hidden = true; return; }
    badge.hidden = false;
    const cellHeight = grid.height / term.rows;
    const x = grid.left - bounds.left + buffer.cursorX * grid.width / term.cols;
    const y = grid.top - bounds.top + row * cellHeight;
    badge.style.left = Math.max(2, Math.min(x, bounds.width - badge.offsetWidth - 4)) + "px";
    badge.style.top = Math.max(0, y + cellHeight + badge.offsetHeight + 6 > bounds.height
      ? y - badge.offsetHeight - 4 : y + cellHeight + 4) + "px";
    badge.style.opacity = "1";
  }
  function hide() { active = false; badge.style.opacity = "0"; badge.hidden = true; }
  const listeners = [term.onCursorMove(position), term.onRender(position), term.onScroll(position), term.onResize(position)];
  signal.addEventListener("abort", () => {
    clearTimeout(timer); listeners.forEach(listener => listener.dispose()); badge.remove();
  }, { once: true });
  return frame => {
    if (frame.type === "ready") ownId = frame.participantId;
    if (frame.type !== "typing") return;
    clearTimeout(timer);
    if (!frame.participantId || frame.participantId === ownId || !frame.name) { hide(); return; }
    badge.textContent = String(frame.name).slice(0, 96);
    active = true; position(); timer = setTimeout(hide, 2000);
  };
}
