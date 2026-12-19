import { attachFileDrop } from "./file-drop.mjs";
import { attachTypingPresence } from "./typing-presence.mjs";
import { attachTouchScroll, terminalScrollDuration } from "./touch-scroll.mjs";
import { createPortal } from "react-dom";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import TerminalFiles from "./TerminalFiles";
import { Button } from "@/components/ui/button";

import { DEFAULT_FONT_SIZE } from "./layout.mjs";
import { themes } from "./themes.mjs";
import { attachTerminalClipboard, writeTerminalClipboard } from "./clipboard.mjs";
import { attachTerminalInput } from "./input.mjs";
import { attachTypeahead } from "./typeahead.mjs";
import { terminalOutput } from "./output.mjs";
import { retryDelay } from "./retry.mjs";
import { attachImagePaste, isPasteKey } from "./image-paste.mjs";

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

export default function SessionPane({ id, files, onFilesChange, fontSize = DEFAULT_FONT_SIZE, colors = themes.default.colors, colorScheme, visible = true, paneVisible = visible, autoFocus, onEnd, onStreamState, onMissing, onRevoked, terminalActions, onBroadcastInput, onToggleBroadcast, shells, onNewShell, onSelectShell, registerSlot, projectedSlot, showingGuest, children }) {
  const element = useRef(null);
  const broadcast = useRef(null);
  broadcast.current = { send: onBroadcastInput, toggle: onToggleBroadcast };
  const home = useRef(null);
  const editorFrame = useRef(null);
  // xterm and its WebSocket stay mounted while their surface moves between
  // the standalone tab and an editor panel on the same SSH host.
  const [surface] = useState(() => {
    const node = document.createElement("div");
    node.className = "relative flex min-h-0 min-w-0 flex-1 flex-col";
    node.dataset.terminalSession = id;
    return node;
  });
  const setSlot = useCallback(node => {
    home.current = node;
    registerSlot(id, node);
  }, [id, registerSlot]);
  useLayoutEffect(() => {
    (projectedSlot || home.current)?.appendChild(surface);
    return () => surface.remove();
  }, [projectedSlot, surface]);
  useLayoutEffect(() => {
    surface.style.display = showingGuest ? "none" : "";
  }, [showingGuest, surface]);
  const showFiles = files?.open === true;
  const [filesMounted, setFilesMounted] = useState(false);
  const [terminalBounds, setTerminalBounds] = useState(null);
  useEffect(() => { if (showFiles && paneVisible) setFilesMounted(true); }, [showFiles, paneVisible]);
  const endCallback = useRef(onEnd);
  endCallback.current = onEnd;
  const missingCallback = useRef(onMissing);
  missingCallback.current = onMissing;
  const retries = useRef(0);
  const selected = useRef(autoFocus);
  const visiblePane = useRef(visible);
  const mountedTerminal = useRef(null);
  const measureTerminal = useRef(null);
  const claimViewport = useRef(null);
  const releaseViewport = useRef(null);
  const currentFontSize = useRef(fontSize);
  useEffect(() => {
    currentFontSize.current = fontSize;
    const term = mountedTerminal.current;
    if (!term || term.options.fontSize === fontSize) return;
    term.options.fontSize = fontSize;
    const frame = requestAnimationFrame(() => measureTerminal.current?.());
    return () => cancelAnimationFrame(frame);
  }, [fontSize]);
  const palette = useRef(colors);
  useEffect(() => {
    palette.current = colors;
    if (mountedTerminal.current) mountedTerminal.current.options.theme = colors;
  }, [colors]);
  useEffect(() => {
    visiblePane.current = visible;
    if (mountedTerminal.current) mountedTerminal.current.options.cursorBlink = visible;
    if (!visible) { releaseViewport.current?.(); return; }
    const frame = requestAnimationFrame(() => measureTerminal.current?.());
    return () => cancelAnimationFrame(frame);
  }, [visible]);
  const readyTerminal = useRef(null);
  useEffect(() => {
    selected.current = visible && autoFocus;
    if (visible && autoFocus) focusTerminal(readyTerminal.current);
  }, [autoFocus, visible]);
  const [copySelection, setCopySelection] = useState(null);
  const [pasteStatus, setPasteStatus] = useState("");
  const [message, setMessage] = useState("Connecting…");
  const [attempt, setAttempt] = useState(0);
  const [phase, setPhase] = useState("connecting");
  const [paused, setPaused] = useState(false);
  useEffect(() => {
    onStreamState(id, phase);
    return () => onStreamState(id, undefined);
  }, [id, phase, onStreamState]);
  useEffect(() => {
    if (paused) return;
    const controller = new AbortController();
    let disposed = false,
      term,
      fit,
      socket,
      disposeClipboard,
      resize,
      timer,
      recoveryTimer,
      viewportTimer,
      frame;
    function scheduleRetry() {
      if (disposed) return;
      const delay = retryDelay(retries.current++);
      setPhase("waiting");
      setMessage(`Connection interrupted. Retrying in ${Math.ceil(delay / 1000)}s…`);
      timer = setTimeout(() => setAttempt(n => n + 1), delay);
    }
    async function connect() {
      setPhase("connecting");
      setMessage("Connecting…");
      const [{ Terminal }, { FitAddon }] = await Promise.all([
        import("@xterm/xterm/lib/xterm.js"),
        import("@xterm/addon-fit/lib/addon-fit.js"),
      ]);
      if (disposed) return;
      term = new Terminal({
        cursorBlink: visiblePane.current,
        fontSize: currentFontSize.current,
        fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        scrollback: 4000,
        scrollSensitivity: 1.4,
        smoothScrollDuration: terminalScrollDuration(),
        theme: palette.current,
      });
      mountedTerminal.current = term;
      fit = new FitAddon();
      term.loadAddon(fit);
      term.open(element.current);
      disposeClipboard = attachTerminalClipboard(term, element.current, setCopySelection);
      const url = new URL(
        `/api/ssh-sessions/${encodeURIComponent(id)}/stream`,
        window.location.origin,
      );
      url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(url);
      socket.binaryType = "arraybuffer";
      let lastSize;
      let followsRemoteSize = false;
      let ownsViewport = false;
      let pendingClaim = false;
      let supportsRelease = false;
      let supportsViewportUpdates = false;
      let lastClaim = -Infinity;
      let firstReplay = false;
      let truncatedReplay = false;
      let awaitingRepaint = false;
      let probingSince = null;
      function sendSize(cols, rows, claim = true) {
        if (!visiblePane.current || document.hidden || socket.readyState !== WebSocket.OPEN) return;
        cols = Math.max(1, Math.min(1000, cols));
        rows = Math.max(1, Math.min(1000, rows));
        const size = cols + "x" + rows;
        if (size === lastSize) return;
        lastSize = size;
        socket.send(JSON.stringify({type:claim ? "resize" : "update_viewport",cols,rows}));
      }
      function restoreSize() {
        clearTimeout(recoveryTimer);
        probingSince = null;
        const proposed = fit.proposeDimensions();
        if (!disposed && proposed) sendSize(proposed.cols, proposed.rows, !supportsViewportUpdates);
      }
      function measure(claimSize = false) {
        if (claimSize) pendingClaim = true;
        if (!element.current?.clientWidth || !element.current?.clientHeight) return;
        const proposed = fit.proposeDimensions();
        if (!proposed) return;
        // On refresh the file workbench may still be laying out the terminal.
        // Register this viewer with the broker as soon as it has usable bounds.
        claimSize = pendingClaim;
        pendingClaim = false;
        const { cols, rows } = proposed;
        if (!followsRemoteSize) fit.fit();
        // Curses replays can start mid-screen or contain output from an older
        // geometry. A real PTY size transition asks the running app to redraw.
        if ((claimSize || ownsViewport) && awaitingRepaint && socket.readyState === WebSocket.OPEN) {
          // A partial ANSI replay contains deltas, not a complete grid. Make the
          // remote TUI repaint even when the restored viewport has the same size.
          awaitingRepaint = false;
          probingSince = performance.now();
          sendSize(cols, rows > 1 ? rows - 1 : 2, claimSize || !supportsViewportUpdates);
          recoveryTimer = setTimeout(restoreSize, 1500);
        } else if ((claimSize || supportsViewportUpdates) && probingSince === null) {
          sendSize(cols, rows, claimSize);
        }
      }
      function release() {
        pendingClaim = false;
        ownsViewport = false;
        clearTimeout(recoveryTimer);
        probingSince = null;
        lastSize = undefined;
        if (supportsRelease && socket.readyState === WebSocket.OPEN)
          socket.send(JSON.stringify({type:"release_viewport"}));
      }
      releaseViewport.current = release;
      function claim() {
        if (!visiblePane.current || document.hidden || socket.readyState !== WebSocket.OPEN) return;
        const now = performance.now();
        if (now - lastClaim < 250) return;
        lastClaim = now;
        ownsViewport = true;
        lastSize = undefined;
        measure(true);
      }
      for (const event of ["pointerdown", "keydown", "paste"]) {
        element.current.addEventListener(event, claim, {capture: true, signal: controller.signal});
      }
      document.addEventListener("visibilitychange", () => {
        if (document.hidden) release();
      }, {signal: controller.signal});
      claimViewport.current = claim;
      measureTerminal.current = measure;
      function scheduleMeasure() {
        if (disposed || frame) return;
        frame = requestAnimationFrame(() => { frame = 0; measure(); });
      }
      resize = new ResizeObserver(() => {
        clearTimeout(viewportTimer);
        viewportTimer = setTimeout(scheduleMeasure, 80);
      });
      resize.observe(element.current);
      document.fonts?.ready.then(scheduleMeasure);
      document.fonts?.addEventListener("loadingdone", scheduleMeasure, {signal: controller.signal});
      measure();
      let scrollGesture = 0;
      attachTouchScroll(term, element.current, {
        signal: controller.signal,
        activity: () => { scrollGesture++; },
        scrollTmux: async lines => {
          const response = await fetch(`/api/ssh-sessions/${encodeURIComponent(id)}/tmux/scroll`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ lines }), signal: controller.signal,
          });
          if (!response.ok) throw Error("History unavailable");
          return (await response.json()).handled === true;
        },
      });
      for (const event of ["wheel", "pointerdown", "keydown"]) {
        element.current.addEventListener(event, () => { scrollGesture++; }, {
          signal: controller.signal, capture: true, passive: true,
        });
      }
      function sendInput(bytes) {
        if (socket.readyState !== WebSocket.OPEN) return;
        for (let i = 0; i < bytes.length; i += 32768)
          socket.send(bytes.subarray(i, i + 32768));
      }
      let localPaste = false;
      function pasteFilePath(path) {
        localPaste = true;
        try { term.paste(path); } finally { localPaste = false; }
      }
      function mirrorInput(bytes) {
        if (!localPaste && document.activeElement === term.textarea)
          broadcast.current.send?.(id, bytes);
      }
      term.attachCustomKeyEventHandler((event) => {
        const modifier = /Mac|iPhone|iPad/.test(navigator.platform)
          ? event.metaKey && !event.ctrlKey && !event.shiftKey
          : event.ctrlKey && event.shiftKey && !event.metaKey;
        if (modifier && !event.altKey && !event.isComposing && event.key.toLowerCase() === "b" &&
            broadcast.current.toggle?.(id, event.type === "keydown" && !event.repeat)) {
          event.preventDefault();
          return false;
        }
        if (isPasteKey(event)) return false;
        if (!event.ctrlKey || event.altKey || event.metaKey || event.shiftKey ||
            event.isComposing || event.key.toLowerCase() !== "l") return true;
        // Let the remote shell handle Ctrl+L while keeping focus in this pane.
        event.preventDefault();
        event.stopPropagation();
        if (event.type === "keydown") { const bytes = Uint8Array.of(0x0c); sendInput(bytes); mirrorInput(bytes); }
        return false;
      });
      const chooseImage = attachImagePaste(element.current, {
        signal: controller.signal,
        status: setPasteStatus,
        pasteFilePath,
        paste: text => { if (socket.readyState === WebSocket.OPEN) term.paste(text); else throw Error("The terminal disconnected. Paste again after reconnecting."); },
        upload: async file => {
          if (socket.readyState !== WebSocket.OPEN) throw Error("Wait for the terminal to connect before pasting.");
          const response = await fetch(`/api/ssh-sessions/${encodeURIComponent(id)}/image`, {
            method: "POST", body: file, headers: {"Content-Type": file.type}, signal: controller.signal,
          });
          const result = await response.json().catch(() => null);
          if (!response.ok) throw Error(typeof result?.detail === "string" ? result.detail : "Image transfer failed. Please try again.");
          return result.path;
        },
      });
      attachFileDrop(element.current, {
        url: `/api/ssh-sessions/${encodeURIComponent(id)}/files`, signal: controller.signal,
        ready: () => socket.readyState === WebSocket.OPEN,
        paste: pasteFilePath,
      });
      const presence = attachTypingPresence(term, element.current, controller.signal);
      const reconcileEcho = attachTypeahead(term, controller.signal);
      const writeOutput = terminalOutput(term, () => disposed);
      const sendTmuxKey = attachTerminalInput(term, sendInput, mirrorInput);
      socket.onmessage = ({ data }) => {
        if (disposed) return;
        if (data instanceof ArrayBuffer) {
          const replay = firstReplay;
          firstReplay = false;
          if (probingSince !== null && performance.now() - probingSince >= 100) restoreSize();
          const buffer = term.buffer.active;
          const follow = buffer.viewportY === buffer.baseY;
          const gesture = scrollGesture;
          writeOutput(new Uint8Array(data), replay, () => {
            if (disposed) return;
            reconcileEcho();
            if (replay && (truncatedReplay || term.buffer.active.type === "alternate")) {
              awaitingRepaint = true;
              scheduleMeasure();
            }
            if (follow && gesture === scrollGesture && buffer === term.buffer.active &&
                buffer.viewportY < buffer.baseY) term.scrollToBottom();
          });
          return;
        }
        try {
          const event = JSON.parse(data);
          presence(event);
          if ((event.type === "ready" || event.type === "size") &&
              [event.cols, event.rows].every(value => Number.isInteger(value) && value >= 1 && value <= 1000)) {
            followsRemoteSize = true;
            if (event.type === "size" && `${event.cols}x${event.rows}` !== lastSize) {
              ownsViewport = false;
              clearTimeout(recoveryTimer);
              probingSince = null;
              awaitingRepaint = false;
            }
            // Resize in stream order, after any previously received output.
            writeOutput("", false, () => term.resize(event.cols, event.rows));
          }
          if (event.type === "ready") {
            supportsRelease = event.viewportRelease === true;
            supportsViewportUpdates = event.viewportUpdates === true;
            firstReplay = event.replay !== false;
            truncatedReplay = event.truncated === true;
            retries.current = 0;
            setPhase("ready");
            setMessage("");
            claim();
            readyTerminal.current = term;
            terminalActions.current.set(id, { editorCommand: command => editorFrame.current?.contentWindow?.postMessage(command, location.origin), sendTmuxKey, chooseImage, sendInput, focus: () => focusTerminal(term) });
            if (selected.current) focusTerminal(term);
          }
        } catch {
          setMessage("Invalid terminal response.");
        }
      };
      socket.onclose = async (event) => {
        if (disposed) return;
        terminalActions.current.delete(id);
        setPhase("connecting");
        if (event.code === 1000 && event.reason === "SSH session closed") {
          endCallback.current(id);
          return;
        }
        if (event.code === 1008) {
          onRevoked(id);
          setPhase("ended");
          setMessage(event.reason || "Session closed.");
          return;
        }
        try {
          const response = await fetch("/api/ssh-sessions", {
            cache: "no-store",
            signal: controller.signal,
          });
          const data = response.ok ? await response.json() : null;
          if (disposed) return;
          if (data && !data.sessions.some((s) => s.id === id)) {
            setPhase("replacing");
            setMessage("Reopening SSH session…");
            missingCallback.current(id);
            return;
          }
          if (response.status === 401 || response.status === 403) {
            onRevoked(id);
            setPhase("ended");
            setMessage("Session closed.");
            return;
          }
        } catch {
          if (disposed) return;
        }
        scheduleRetry();
      };
    }
    connect().catch(scheduleRetry);
    return () => {
      disposed = true;
      controller.abort();
      terminalActions.current.delete(id);
      readyTerminal.current = null;
      measureTerminal.current = null;
      claimViewport.current = null;
      releaseViewport.current = null;
      mountedTerminal.current = null;
      clearTimeout(timer);
      clearTimeout(recoveryTimer);
      clearTimeout(viewportTimer);
      cancelAnimationFrame(frame);
      resize?.disconnect();
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
      disposeClipboard?.();
      term?.dispose();
    };
  }, [id, attempt, onRevoked, paused]);
  return (
    <div data-terminal-surface style={{background: colors.background}} className="relative flex min-h-0 min-w-0 flex-1 flex-col">
      {(filesMounted || (showFiles && paneVisible)) && <TerminalFiles frame={editorFrame} key={id} id={id} visible={showFiles} colorScheme={colorScheme}
        shells={shells} onNewShell={onNewShell} onSelectShell={onSelectShell}
        settings={files} onChange={onFilesChange} onBounds={setTerminalBounds}
        onResizeEnd={() => claimViewport.current?.()} />}
      <div ref={setSlot} data-live-terminal className="relative flex min-h-0 min-w-0 flex-1 flex-col"
        style={showFiles ? terminalBounds
          ? {position: "absolute", ...terminalBounds, background: colors.background}
          : {display: "none"} : undefined} />
      {createPortal(<>
        {!message && !copySelection && children}
        {copySelection && (
          <Button size="sm" variant="secondary" className="absolute right-3 top-2 z-10"
            onClick={async () => { if (await writeTerminalClipboard(copySelection)) setCopySelection(null); }}>
            Copy selection
          </Button>
        )}
        {pasteStatus && <div role="status" className="absolute bottom-3 right-3 z-10 max-w-[90%] rounded-lg bg-zinc-800 px-3 py-2 text-xs text-zinc-200 shadow-sm" onClick={() => setPasteStatus("")}>{pasteStatus}</div>}
        {message && (
          <div
            className="flex items-center justify-between gap-2 bg-zinc-800 px-3 py-1 text-xs text-zinc-200"
            role="status"
          >
            {message}
            {(phase === "waiting" || phase === "connecting") && (
              <Button size="sm" variant="ghost" onClick={() => {
                setPaused(true);
                setPhase("paused");
                setMessage("Connection paused.");
              }}>Cancel</Button>
            )}
            {phase === "paused" && (
              <Button size="sm" variant="ghost" onClick={() => {
                retries.current = 0;
                setPaused(false);
              }}>Reconnect</Button>
            )}
          </div>
        )}
        <div className="relative m-2 min-h-0 min-w-0 flex-1 overflow-hidden" ref={element} />
      </>, surface)}
    </div>
  );
}
