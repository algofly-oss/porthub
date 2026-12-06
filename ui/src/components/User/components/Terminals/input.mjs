// tmux hands its PTY back to the shell before the browser receives its mouse
// mode reset. Stop forwarding xterm mouse reports as soon as detach is sent.
export function attachTerminalInput(term, send) {
  const encoder = new TextEncoder();
  let prefix = false;
  let suppressMouseUntil = 0;

  function detaching() {
    if (term.modes.mouseTrackingMode !== "none") {
      // A remapped prefix or binding may leave the application running.
      suppressMouseUntil = performance.now() + 5000;
    }
  }

  term.buffer.onBufferChange(() => { suppressMouseUntil = 0; prefix = false; });
  term.onKey(({ key }) => {
    if (prefix && key === "d") detaching();
    prefix = key === "\x02";
  });
  term.onData(data => {
    if (suppressMouseUntil > performance.now() && /^\x1b\[<\d+;\d+;\d+[Mm]$/.test(data)) return;
    send(encoder.encode(data));
  });
  term.onBinary(data => {
    if (suppressMouseUntil > performance.now() && data.length === 6 && data.startsWith("\x1b[M")) return;
    send(Uint8Array.from(data, c => c.charCodeAt(0)));
  });
  return key => {
    prefix = false;
    if (key === "d") detaching();
    send(Uint8Array.of(2, key.charCodeAt(0)));
  };
}
