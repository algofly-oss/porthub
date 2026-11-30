// Parse each frame completely before the next frame can change reply policy.
// Historical device queries must render without replying to the live PTY.
export function terminalOutput(term, disposed = () => false) {
  let pending = Promise.resolve();
  return (bytes, replay, complete = () => {}) => {
    pending = pending.then(() => new Promise(resolve => {
      if (disposed()) { resolve(); return; }
      const disabled = term.options.disableStdin;
      if (replay) term.options.disableStdin = true;
      term.write(bytes, () => {
        if (!disposed()) {
          term.options.disableStdin = disabled;
          complete();
        }
        resolve();
      });
    }));
    return pending;
  };
}
