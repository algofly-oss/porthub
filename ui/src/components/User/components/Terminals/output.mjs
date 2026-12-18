// xterm already parses writes and runs their callbacks in order, including
// resize callbacks. Feeding it one live frame per timer stalls busy sessions.
// Only historical writes need a barrier, to suppress replies to old queries.
export function terminalOutput(term, disposed = () => false) {
  let last = Promise.resolve();
  let barrier;
  return (bytes, replay, complete = () => {}) => {
    const write = () => new Promise(resolve => {
      if (disposed()) { resolve(); return; }
      const disabled = term.options.disableStdin;
      if (replay) term.options.disableStdin = true;
      term.write(bytes, () => {
        if (!disposed()) {
          if (replay) term.options.disableStdin = disabled;
          complete();
        }
        resolve();
      });
    });
    if (replay) {
      const pending = last.then(write);
      barrier = pending;
      pending.then(() => { if (barrier === pending) barrier = undefined; });
      last = pending;
    } else {
      last = barrier ? barrier.then(write) : write();
    }
    return last;
  };
}
