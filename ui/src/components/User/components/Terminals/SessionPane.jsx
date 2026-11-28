import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";

function focusTerminal(term) {
  if (document.querySelector('[role="dialog"]')) return;
  const active = document.activeElement;
  if (
    active?.isContentEditable ||
    (active?.matches("input,textarea,select") &&
      !active.classList.contains("xterm-helper-textarea"))
  )
    return;
  term?.focus();
}

export default function SessionPane({ id, autoFocus, onEnd, onStreamState }) {
  const element = useRef(null);
  const endCallback = useRef(onEnd);
  endCallback.current = onEnd;
  const selected = useRef(autoFocus);
  const readyTerminal = useRef(null);
  useEffect(() => {
    selected.current = autoFocus;
    if (autoFocus) focusTerminal(readyTerminal.current);
  }, [autoFocus]);
  const [message, setMessage] = useState("Connecting…");
  const [attempt, setAttempt] = useState(0);
  const [ended, setEnded] = useState(false);
  useEffect(() => {
    let disposed = false,
      term,
      fit,
      socket,
      resize,
      timer,
      frame;
    async function connect() {
      const [{ Terminal }, { FitAddon }] = await Promise.all([
        import("@xterm/xterm/lib/xterm.js"),
        import("@xterm/addon-fit/lib/addon-fit.js"),
      ]);
      if (disposed) return;
      setMessage("Connecting…");
      term = new Terminal({
        cursorBlink: true,
        fontSize: 14,
        fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        scrollback: 4000,
        theme: { background: "#000000", foreground: "#e1e5eb" },
      });
      fit = new FitAddon();
      term.loadAddon(fit);
      term.open(element.current);
      const url = new URL(
        `/api/ssh-sessions/${encodeURIComponent(id)}/stream`,
        window.location.origin,
      );
      url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(url);
      socket.binaryType = "arraybuffer";
      function measure() {
        if (!element.current?.clientWidth || !element.current?.clientHeight)
          return;
        fit.fit();
        if (socket.readyState === WebSocket.OPEN)
          socket.send(
            JSON.stringify({
              type: "resize",
              cols: Math.max(1, Math.min(1000, term.cols)),
              rows: Math.max(1, Math.min(1000, term.rows)),
            }),
          );
      }
      resize = new ResizeObserver(() => {
        cancelAnimationFrame(frame);
        frame = requestAnimationFrame(measure);
      });
      resize.observe(element.current);
      const encoder = new TextEncoder();
      function sendInput(bytes) {
        if (socket.readyState !== WebSocket.OPEN) return;
        for (let i = 0; i < bytes.length; i += 32768)
          socket.send(bytes.subarray(i, i + 32768));
      }
      term.attachCustomKeyEventHandler((event) => {
        if (!event.ctrlKey || event.altKey || event.metaKey || event.shiftKey ||
            event.isComposing || event.key.toLowerCase() !== "l") return true;
        // Let the remote shell handle Ctrl+L while keeping focus in this pane.
        event.preventDefault();
        event.stopPropagation();
        if (event.type === "keydown") sendInput(Uint8Array.of(0x0c));
        return false;
      });
      term.onData((data) => sendInput(encoder.encode(data)));
      term.onBinary((data) =>
        sendInput(Uint8Array.from(data, (c) => c.charCodeAt(0))),
      );
      socket.onmessage = ({ data }) => {
        if (disposed) return;
        if (data instanceof ArrayBuffer) {
          term.write(new Uint8Array(data));
          return;
        }
        try {
          const event = JSON.parse(data);
          if (event.type === "ready") {
            setMessage(event.truncated ? "Earlier output was truncated." : "");
            measure();
            readyTerminal.current = term;
            onStreamState(id, true);
            if (selected.current) focusTerminal(term);
          }
        } catch {
          setMessage("Invalid terminal response.");
        }
      };
      socket.onclose = async (event) => {
        if (disposed) return;
        onStreamState(id, false);
        if (event.code === 1000) {
          endCallback.current(id);
          return;
        }
        if (event.code === 1008) {
          setEnded(true);
          setMessage(event.reason || "Session closed.");
          return;
        }
        try {
          const response = await fetch("/api/ssh-sessions", {
            cache: "no-store",
          });
          const data = response.ok ? await response.json() : null;
          if (disposed) return;
          if (data && !data.sessions.some((s) => s.id === id)) {
            endCallback.current(id);
            return;
          }
          if (response.status === 401 || response.status === 403) {
            setEnded(true);
            setMessage("Session closed.");
            return;
          }
        } catch {
          if (disposed) return;
        }
        setMessage("Connection interrupted. Reconnecting…");
        timer = setTimeout(() => setAttempt((n) => n + 1), 3000);
      };
    }
    connect().catch(() => {
      if (!disposed) setMessage("Could not open the terminal.");
    });
    return () => {
      disposed = true;
      onStreamState(id, false);
      readyTerminal.current = null;
      clearTimeout(timer);
      cancelAnimationFrame(frame);
      resize?.disconnect();
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
      term?.dispose();
    };
  }, [id, attempt, onStreamState]);
  return (
    <div className="relative flex min-h-0 min-w-0 flex-1 flex-col bg-[#000000]">
      {message && (
        <div
          className="flex items-center justify-between gap-2 bg-zinc-800 px-3 py-1 text-xs text-zinc-200"
          role="status"
        >
          {message}
          {!ended && message !== "Connecting…" && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setAttempt((n) => n + 1)}
            >
              Reconnect
            </Button>
          )}
        </div>
      )}
      <div className="min-h-0 flex-1 overflow-hidden p-2" ref={element} />
    </div>
  );
}
