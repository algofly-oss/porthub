import { useEffect, useRef, useState } from "react";
import { attachFileDrop } from "./file-drop.mjs";
export default function TerminalFiles({ frame, id, visible, colorScheme, settings, onChange, onBounds, onResizeEnd, shells, onNewShell, onSelectShell }) {
  const surface = useRef(null);
  const upload = useRef(null);
  useEffect(() => {
    const controller = new AbortController();
    upload.current = attachFileDrop(surface.current, {
      url: "/api/ssh-sessions/" + encodeURIComponent(id) + "/files", ready: () => true,
      signal: controller.signal, listen: false,
      onUploaded: () => frame.current?.contentWindow?.postMessage("porthub-refresh-files", location.origin),
    });
    return () => controller.abort();
  }, [id]);
  const [folder, setFolder] = useState(null);
  const [source] = useState(() => "/terminal-editor/index.html#" + new URLSearchParams({
    session: id, theme: colorScheme, ...(settings?.path && {file: settings.path}),
    ...(settings?.ratio && {terminalHeight: settings.ratio}),
  }));
  const sendTheme = () => frame.current?.contentWindow?.postMessage({type: "porthub-theme", colorScheme}, location.origin);
  useEffect(sendTheme, [colorScheme]);
  useEffect(() => {
    const receive = event => {
      const iframe = frame.current;
      if (!iframe || event.origin !== location.origin || event.source !== iframe.contentWindow) return;
      const data = event.data;
      if (data?.type === "porthub-theme-ready") sendTheme();
      if (data?.type === "porthub-new-terminal") onNewShell();
      if (data?.type === "porthub-select-terminal") onSelectShell(data.id);
      if (data?.type === "porthub-explorer-upload") upload.current?.(data.files, data.directory, data.hasDirectory);
      if (data?.type === "porthub-folder") setFolder(data);
      if (data?.type === "porthub-terminal-bounds") {
        const bounds = data.bounds;
        onBounds(bounds && {...bounds, top: iframe.offsetTop + bounds.top, left: iframe.offsetLeft + bounds.left});
      }
      if (data?.type === "porthub-active-file") onChange({path: data.path});
      if (data?.type === "porthub-terminal-resized") {
        if (data.ratio > 0 && data.ratio < 1) onChange({ratio: data.ratio});
        onResizeEnd();
      }
    };
    window.addEventListener("message", receive);
    return () => window.removeEventListener("message", receive);
  }, [onChange, onBounds, onResizeEnd, onNewShell, onSelectShell, colorScheme]);
  useEffect(() => {
    if (visible) frame.current?.contentWindow?.postMessage("porthub-show", location.origin);
  }, [visible]);
  useEffect(() => {
    if (folder && visible) frame.current?.contentWindow?.postMessage({type: "porthub-panel-shells", shells}, location.origin);
  }, [folder, visible, shells]);
  return (
    <section ref={surface} aria-label="Terminal files" className={visible
      ? "absolute inset-0 flex min-h-0 flex-col bg-background"
      : "hidden"}>
      <iframe ref={frame} title="Terminal file explorer and editor" className="min-h-0 w-full flex-1 border-0"
        src={source} onLoad={sendTheme} style={{colorScheme}} />
    </section>
  );
}
