import { useEffect, useRef, useState } from "react";
import { IconDeviceFloppy, IconLayoutSidebar, IconTerminal2, IconX } from "@tabler/icons-react";

const tool = "grid h-9 w-9 shrink-0 place-items-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:ring-2";

export default function TerminalFiles({ id, visible, settings, onChange, onBounds, onResizeEnd }) {
  const frame = useRef(null);
  const [folder, setFolder] = useState(null);
  const [panelVisible, setPanelVisible] = useState(true);
  const [source] = useState(() => "/terminal-editor/index.html#" + new URLSearchParams({
    session: id, ...(settings?.path && {file: settings.path}),
    ...(settings?.ratio && {terminalHeight: settings.ratio}),
  }));
  useEffect(() => {
    const receive = event => {
      const iframe = frame.current;
      if (!iframe || event.origin !== location.origin || event.source !== iframe.contentWindow) return;
      const data = event.data;
      if (data?.type === "porthub-folder") setFolder(data);
      if (data?.type === "porthub-terminal-bounds") {
        const bounds = data.bounds;
        setPanelVisible(Boolean(bounds));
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
  }, [onChange, onBounds, onResizeEnd]);
  useEffect(() => {
    if (visible) frame.current?.contentWindow?.postMessage("porthub-show", location.origin);
  }, [visible]);
  const send = action => frame.current?.contentWindow?.postMessage(action, location.origin);
  return (
    <section aria-label="Terminal files" className={visible
      ? "absolute inset-0 flex min-h-0 flex-col bg-background"
      : "hidden"}>
      <div className="flex shrink-0 items-center gap-1 border-b border-border bg-dialog px-2">
        <button type="button" className={tool} disabled={!folder} aria-label="Toggle file explorer"
          title="Toggle file explorer" onClick={() => send("porthub-explorer")}><IconLayoutSidebar size={16}/></button>
        <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground" title={folder?.path}>
          {folder?.homeFallback ? "SSH home · " : ""}{folder?.path || "Files"}
        </span>
        {!panelVisible && folder && <button type="button" className={tool} aria-label="Show terminal"
          title="Show terminal" onClick={() => send("porthub-terminal")}><IconTerminal2 size={16}/></button>}
        <button type="button" className={tool} disabled={!folder} aria-label="Save active file"
          title="Save active file" onClick={() => send("porthub-save")}><IconDeviceFloppy size={16}/></button>
        <button type="button" className={tool} aria-label="Hide files" title="Hide files"
          onClick={() => onChange({open: false})}><IconX size={16}/></button>
      </div>
      <iframe ref={frame} title="Terminal file explorer and editor" className="min-h-0 w-full flex-1 border-0"
        src={source} />
    </section>
  );
}
