// tmux hands its PTY back to the shell before the browser receives its mouse
// mode reset. Stop forwarding xterm mouse reports as soon as detach is sent.
export function attachTerminalInput(term, send, broadcast) {
  const encoder = new TextEncoder();
  // xterm emits keyboard, IME and paste data on the same channel as terminal
  // query replies. Its user-input event immediately precedes user-originated data.
  let userInput = false;
  const userEvents = term._core?.coreService?.onUserInput?.(() => { userInput = true; });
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
    if (!userEvents) userInput = true;
    if (prefix && key === "d") detaching();
    prefix = key === "\x02";
  });
  term.onData(data => {
    const fromUser = userInput;
    userInput = false;
    if (suppressMouseUntil > performance.now() && /^\x1b\[<\d+;\d+;\d+[Mm]$/.test(data)) return;
    const bytes = encoder.encode(data);
    send(bytes);
    if (fromUser && !/^\x1b\[(?:<|M|\d+;\d+;\d+M)/.test(data)) broadcast?.(bytes);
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
