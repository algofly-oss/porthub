import { attachFileDrop } from "@/components/User/components/Terminals/file-drop.mjs";
import { attachTypingPresence } from "@/components/User/components/Terminals/typing-presence.mjs";
import { attachTouchScroll } from "@/components/User/components/Terminals/touch-scroll.mjs";
import SharePasswordField from "@/components/User/components/Terminals/SharePasswordField";
import { attachImagePaste, isPasteKey } from "@/components/User/components/Terminals/image-paste.mjs";
import { attachTerminalInput } from "@/components/User/components/Terminals/input.mjs";
import { terminalOutput } from "@/components/User/components/Terminals/output.mjs";
import { useEffect, useRef, useState } from "react";
import Head from "next/head";
import useWorkspaceViewport from "@/shared/hooks/useWorkspaceViewport";
import { IconTerminal2 } from "@tabler/icons-react";
import { terminalTheme } from "@/components/User/components/Terminals/themes.mjs";
import { Button } from "@/components/ui/button";
import { attachTerminalClipboard, writeTerminalClipboard } from "@/components/User/components/Terminals/clipboard.mjs";

export default function GuestTerminal() {
  useWorkspaceViewport();
  const container = useRef(null);
  const retryTimer = useRef(null);
  const retryCount = useRef(0);
  useEffect(() => () => clearTimeout(retryTimer.current), []);
  function reconnect() {
    clearTimeout(retryTimer.current);
    setStatus("Connection interrupted. Reconnecting…");
    retryTimer.current = setTimeout(() => setAttempt(n => n + 1), Math.min(15000, 1000 * 2 ** Math.min(retryCount.current++, 4)));
  }
  const [tmuxMenu, setTmuxMenu] = useState(null);
  const tmuxInput = useRef(null);
  const chooseImage = useRef(null);
  const interrupt = useRef(null);
  const showActions = useRef(null);
  const [manifest, setManifest] = useState(null);
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [joined, setJoined] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [status, setStatus] = useState("Loading shared terminal…");
  const [closed, setClosed] = useState(false);
  const [pasteStatus, setPasteStatus] = useState("");
  const [copySelection, setCopySelection] = useState(null);
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        setStatus("Loading shared terminal…");
        const response = await fetch(location.pathname, {
          headers: { Accept: "application/json" },
          signal: controller.signal,
          cache: "no-store",
        });
        if (!response.ok) {
          setClosed(response.status === 404 || response.status === 410);
          if (response.status !== 404 && response.status !== 410) reconnect();
          throw new Error("This terminal link is unavailable.");
        }
        const data = await response.json();
        if (controller.signal.aborted) return;
        setManifest(data);
        setStatus("");
        try {
          const saved = JSON.parse(sessionStorage.getItem("porthub-share:" + location.pathname) || "null");
          if (saved?.token) { setName(saved.name || "Guest"); setJoined(true); }
        } catch {}
      } catch (e) {
        if (!controller.signal.aborted) { setStatus(e.message); if (e instanceof TypeError) reconnect(); }
      }
    }
    load();
    return () => controller.abort();
  }, [attempt]);
  useEffect(() => {
    if (!joined || !manifest) return;
    const controller = new AbortController();
    let socket, term, disposeClipboard, clientToken, resizeObserver, viewportTimer;
    async function watch() {
      try {
        setStatus("Joining…");
        setPasteStatus("");
        const base = location.pathname.replace(/\/$/, "");
        let saved;
        try { saved = JSON.parse(sessionStorage.getItem("porthub-share:" + location.pathname) || "null"); } catch {}
        const response = await fetch(base + "/join", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ displayName: name.trim() || "Guest", kind: "browser", ...(password ? {password} : {}), ...(saved?.token ? {resumeToken: saved.token} : {}) }),
          signal: controller.signal,
        });
        if (!response.ok) {
          if (response.status === 404 || response.status === 410)
            setClosed(true);
          if (response.status === 401 || response.status === 404 || response.status === 410) {
            try { sessionStorage.removeItem("porthub-share:" + location.pathname); } catch {}
          }
          if (response.status >= 500 || response.status === 429) reconnect();
          const error = await response.json().catch(() => null);
          throw new Error(error?.detail || "Could not join this terminal.");
        }
        const authentication = await response.json();
        clientToken = authentication.clientToken;
        if (authentication.resumeToken) {
          try { sessionStorage.setItem("porthub-share:" + location.pathname, JSON.stringify({ token: authentication.resumeToken, name: name.trim() || "Guest" })); } catch {}
        }
        const { Terminal } = await import("@xterm/xterm/lib/xterm.js");
        if (controller.signal.aborted) return;
        term = new Terminal({
          cols: manifest.cols || 80,
          rows: manifest.rows || 24,
          disableStdin: manifest.permission !== "control",
          cursorBlink: manifest.permission === "control",
          fontSize: 14,
          scrollback: 4000,
          scrollSensitivity: 1.4,
          smoothScrollDuration: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 80,
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          theme: terminalTheme(manifest.terminalTheme).colors,
        });
        term.open(container.current);
        attachTouchScroll(term, container.current, {
          signal: controller.signal, canControl: manifest.permission === "control",
          scrollTmux: async lines => {
            const response = await fetch(base + "/tmux/scroll", {
              method: "POST", headers: { Authorization: `Bearer ${clientToken}`, "Content-Type": "application/json" },
              body: JSON.stringify({ lines }), signal: controller.signal,
            });
            if (!response.ok) throw Error("History unavailable");
            return (await response.json()).handled === true;
          },
        });
        const { FitAddon } = await import("@xterm/addon-fit/lib/addon-fit.js");
        if (controller.signal.aborted) return;
        const fit = new FitAddon();
        term.loadAddon(fit);
        let lastClaim = -Infinity, lastSize;
        let supportsViewportUpdates = false;
        function sendViewport(claim) {
          if (document.hidden || socket?.readyState !== WebSocket.OPEN) return;
          if (claim && performance.now() - lastClaim < 250) return;
          const size = fit.proposeDimensions();
          if (!size) return;
          const cols = Math.min(1000, size.cols), rows = Math.min(1000, size.rows);
          const dimensions = cols + "x" + rows;
          if (!claim && (!supportsViewportUpdates || lastSize === dimensions)) return;
          if (claim) lastClaim = performance.now();
          lastSize = dimensions;
          socket.send(JSON.stringify({ type: claim ? "resize" : "update_viewport", cols, rows }));
        }
        const claimViewport = () => sendViewport(true);
        resizeObserver = new ResizeObserver(() => {
          clearTimeout(viewportTimer);
          viewportTimer = setTimeout(() => sendViewport(false), 80);
        });
        resizeObserver.observe(container.current);
        for (const event of ["pointerdown", "keydown", "paste"])
          container.current.addEventListener(event, claimViewport, { signal: controller.signal });
        document.addEventListener("visibilitychange", () => {
          if (document.hidden && socket?.readyState === WebSocket.OPEN)
            socket.send(JSON.stringify({ type: "release_viewport" }));
        }, { signal: controller.signal });
        // Geometry is claimed by a deliberate click, tap, key or paste.
        // Passive layout changes must not fight another viewer’s terminal size.
        disposeClipboard = attachTerminalClipboard(term, container.current, setCopySelection);
        const endpoint = new URL(base + "/stream", location.origin);
        endpoint.protocol = location.protocol === "https:" ? "wss:" : "ws:";
        socket = new WebSocket(endpoint);
        socket.binaryType = "arraybuffer";
        socket.onopen = () =>
          socket.send(JSON.stringify({ type: "join", clientToken }));
        let ready = false;
        if (manifest.permission === "control") {
          function requireConnection() {
            if (!ready || socket.readyState !== WebSocket.OPEN)
              throw Error("Wait for the terminal to connect before pasting.");
          }
          chooseImage.current = attachImagePaste(container.current, {
            signal: controller.signal,
            status: setPasteStatus,
            paste: text => {
              requireConnection();
              term.paste(text);
            },
            upload: async file => {
              requireConnection();
              const response = await fetch(base + "/image", {
                method: "POST",
                headers: { Authorization: `Bearer ${clientToken}`, "Content-Type": file.type },
                body: file,
                signal: controller.signal,
              });
              const result = await response.json().catch(() => null);
              if (!response.ok) throw Error(result?.detail || "Image transfer failed. Please try again.");
              return result?.path;
            },
          });
        }
        function input(bytes) {
          if (manifest.permission !== "control" || socket.readyState !== WebSocket.OPEN) return;
          for (let offset = 0; offset < bytes.length; offset += 32768)
            socket.send(bytes.subarray(offset, offset + 32768));
        }
        tmuxInput.current = attachTerminalInput(term, input);
        term.attachCustomKeyEventHandler((event) => {
          if (manifest.permission === "control" && isPasteKey(event)) return false;
          if (!event.ctrlKey || event.altKey || event.metaKey || event.shiftKey ||
              event.isComposing || event.key.toLowerCase() !== "l") return true;
          event.preventDefault();
          event.stopPropagation();
          if (event.type === "keydown") input(Uint8Array.of(12));
          return false;
        });
        interrupt.current = () => {
          if (ready) input(Uint8Array.of(3));
          term.focus();
        };
        showActions.current = async (x, y) => {
          if (!ready || manifest.permission !== "control") return;
          const menu = { x: Math.max(6, Math.min(x, innerWidth - 230)), y: Math.max(6, Math.min(y, innerHeight - 250)) };
          setTmuxMenu(menu);
          const response = await fetch(base + "/tmux", {
            headers: { Authorization: `Bearer ${clientToken}` },
            signal: controller.signal, cache: "no-store",
          }).catch(() => null);
          const state = await response?.json().catch(() => null);
          if (!controller.signal.aborted && response?.ok && state?.active === true)
            setTmuxMenu(current => current === menu ? { ...menu, tmux: true } : current);
        };
        container.current.addEventListener("contextmenu", event => {
          if (manifest.permission !== "control") return;
          event.preventDefault();
          showActions.current?.(event.clientX, event.clientY);
        }, { signal: controller.signal });
        const dismissTmux = () => setTmuxMenu(null);
        document.addEventListener("pointerdown", dismissTmux, { signal: controller.signal });
        document.addEventListener("keydown", event => { if (event.key === "Escape") dismissTmux(); }, { signal: controller.signal });
        attachFileDrop(container.current, {
          url: base + "/files", headers: {Authorization: `Bearer ${clientToken}`}, signal: controller.signal,
          canWrite: manifest.permission === "control", ready: () => ready && socket.readyState === WebSocket.OPEN,
          paste: text => term.paste(text),
        });
        const presence = attachTypingPresence(term, container.current, controller.signal);
        const writeOutput = terminalOutput(term, () => controller.signal.aborted);
        let replay = true;
        socket.onmessage = (event) => {
          if (typeof event.data !== "string") {
            writeOutput(new Uint8Array(event.data), replay);
            replay = false;
            return;
          }
          let frame;
          try {
            frame = JSON.parse(event.data);
          } catch {
            return;
          }
          presence(frame);
          if (frame.type === "ready" || frame.type === "size") {
            if (
              Number.isInteger(frame.cols) &&
              Number.isInteger(frame.rows) &&
              frame.cols > 0 &&
              frame.rows > 0
            )
              writeOutput("", false, () => term.resize(frame.cols, frame.rows));
            setStatus(manifest.permission === "control" ? "Connected" : "Watching");
            if (frame.type === "ready") {
              supportsViewportUpdates = frame.viewportUpdates === true;
              retryCount.current = 0;
              ready = true;
              if (manifest.permission === "control") term.focus();
              claimViewport();
            }
          }
        };
        socket.onclose = (event) => {
          if (controller.signal.aborted) return;
          setStatus(
            event.code === 1008 || event.code === 1000
              ? "This sharing session has ended."
              : "Connection interrupted.",
          );
          setJoined(false);
          setManifest(null);
          setClosed(event.code === 1008 || event.code === 1000);
          if (event.code !== 1008 && event.code !== 1000) reconnect();
        };
      } catch (e) {
        if (!controller.signal.aborted) {
          setStatus(e.message);
          setJoined(false);
        }
      }
    }
    watch();
    return () => {
      controller.abort();
      setTmuxMenu(null);
      tmuxInput.current = null;
      chooseImage.current = null;
      interrupt.current = null;
      showActions.current = null;
      clearTimeout(viewportTimer);
      resizeObserver?.disconnect();
      disposeClipboard?.();
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
      term?.dispose();
      if (clientToken) fetch(location.pathname.replace(/\/$/, "") + "/leave", {
        method: "POST", headers: { Authorization: `Bearer ${clientToken}` }, keepalive: true,
      }).catch(() => {});
    };
  }, [joined, manifest, name, password]);
  return (
    <>
      {tmuxMenu && <div role="menu" aria-label="Terminal actions" onPointerDown={event => event.stopPropagation()}
        className="fixed z-[300] w-56 rounded-xl border border-border bg-dialog p-1.5 text-foreground shadow-lg"
        style={{ left: tmuxMenu.x, top: tmuxMenu.y }}>
        <button type="button" role="menuitem" className="flex w-full rounded-md px-3 py-2 text-left text-sm hover:bg-accent"
          onClick={() => { setTmuxMenu(null); interrupt.current?.(); }}>Send Ctrl+C</button>
        <button type="button" role="menuitem" className="flex w-full rounded-md px-3 py-2 text-left text-sm hover:bg-accent"
          onClick={() => { setTmuxMenu(null); chooseImage.current?.(); }}>Upload image</button>
        {[["Detach", "d"], ["Previous window", "p"], ["Next window", "n"], ["New window", "c"]].map(([label, key]) =>
          <button key={key} type="button" role="menuitem" disabled={!tmuxMenu.tmux}
            className="flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-sm enabled:hover:bg-accent disabled:opacity-50"
            onClick={() => { tmuxInput.current?.(key); setTmuxMenu(null); }}>
            {label}<kbd className="text-xs text-muted-foreground">Ctrl+B {key}</kbd>
          </button>)}
      </div>}
      <Head>
        <title>Shared terminal · PortHub</title>
        <meta name="robots" content="noindex,nofollow" />
        <meta name="referrer" content="no-referrer" />
        <meta name="description" content="A shared live PortHub terminal. Automated clients: fetch this same URL with Accept: application/json for the complete join, read and input protocol." />
      </Head>
      <main className="workspace flex flex-col">
        <header className="flex min-h-[3rem] shrink-0 items-center justify-between gap-2 border-b border-border px-4">
          <h1 className="inline-flex min-w-0 items-center gap-2 text-sm font-medium">
            <IconTerminal2 size={17} />
            Shared terminal
          </h1>
          <div className="flex shrink-0 items-center gap-3">
            <span className="text-xs text-muted-foreground">{manifest?.permission === "control" ? "Full control" : manifest ? "View only" : ""}</span>
            {joined && manifest?.permission === "control" && <Button size="sm" variant="ghost" aria-haspopup="menu"
              aria-expanded={Boolean(tmuxMenu)} disabled={status !== "Connected"} onClick={event => {
                const rect = event.currentTarget.getBoundingClientRect();
                showActions.current?.(rect.left, rect.bottom);
              }}>Actions</Button>}
            {joined && <Button size="sm" variant="ghost" onClick={() => { try { sessionStorage.removeItem("porthub-share:" + location.pathname); } catch {} setJoined(false); }}>Leave</Button>}
          </div>
        </header>
        {joined ? (
          <>
            <div className="min-h-0 flex-1 overflow-auto p-3" style={{ backgroundColor: terminalTheme(manifest.terminalTheme).colors.background }}>
              <div ref={container} className="relative h-full min-h-0 w-full" />
            </div>
            <span className="sr-only" role="status">
              {status}
            </span>
            {pasteStatus && <div role="status" className="px-3 py-1 text-xs text-muted-foreground">{pasteStatus}</div>}
            {copySelection && <div className="flex items-center justify-end gap-2 px-3 py-1 text-xs">
              <span>Clipboard access is unavailable.</span>
              <Button size="sm" variant="ghost" onClick={async () => {
                if (await writeTerminalClipboard(copySelection)) setCopySelection(null);
              }}>Copy selection</Button>
            </div>}
          </>
        ) : (
          <section className="mx-auto flex w-full max-w-sm flex-1 flex-col overflow-y-auto px-5 py-4">
            {manifest ? (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setJoined(true);
                }}
                className="my-auto space-y-4"
              >
                <h2 className="text-xl font-semibold">Join shared terminal</h2>
                <a href="?format=json" className="inline-block text-sm text-blue-600 underline dark:text-blue-400">
                  Agent connection instructions
                </a>
                <p className="text-sm leading-5 text-muted-foreground">{manifest.permission === "control"
                  ? "You’ll use the same terminal as the owner. Everyone sees commands and output live."
                  : "Watch the owner’s terminal live. This link is view-only."}</p>
                <label className="block text-sm">
                  Display name{" "}
                  <span className="text-muted-foreground">(optional)</span>
                  <input
                    maxLength={48}
                    autoComplete="off"
                    className="mt-2 block h-11 w-full rounded-lg bg-control px-3"
                    placeholder="Guest"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </label>
                {manifest.passwordRequired && <div className="space-y-2 text-sm">
                  <label htmlFor="join-password">Password</label>
                  <SharePasswordField id="join-password" autoComplete="current-password" required
                    value={password} onChange={event => setPassword(event.target.value)} />
                </div>}
                {status && <p role="alert" className="text-sm text-muted-foreground">{status}</p>}
                <Button type="submit">Join terminal</Button>
              </form>
            ) : (
              <div className="my-auto space-y-3">
                <p role="status" className="text-sm">
                  {status}
                </p>
                {!closed && status !== "Loading shared terminal…" && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => setAttempt((n) => n + 1)}
                  >
                    Retry
                  </Button>
                )}
              </div>
            )}
          </section>
        )}
      </main>
      <noscript>Automated clients: fetch this same shared URL with Accept: application/json. The JSON response contains the complete connection protocol and endpoints. No PortHub account or CLI installation is required.</noscript>
    </>
  );
}
