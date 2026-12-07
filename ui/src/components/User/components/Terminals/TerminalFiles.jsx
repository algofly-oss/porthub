import { useEffect, useRef, useState } from "react";
import { IconDeviceFloppy, IconLayoutSidebar, IconX } from "@tabler/icons-react";

const tool = "grid h-9 w-9 shrink-0 place-items-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:ring-2";

export default function TerminalFiles({ id, visible, onHide }) {
  const frame = useRef(null);
  const [folder, setFolder] = useState(null);
  useEffect(() => {
    const receive = event => {
      if (event.origin === location.origin && event.source === frame.current?.contentWindow &&
          event.data?.type === "porthub-folder") setFolder(event.data);
    };
    window.addEventListener("message", receive);
    return () => window.removeEventListener("message", receive);
  }, []);
  useEffect(() => {
    if (visible) frame.current?.contentWindow?.postMessage("porthub-show", location.origin);
  }, [visible]);
  const send = action => frame.current?.contentWindow?.postMessage(action, location.origin);
  return (
    <section aria-label="Terminal files" className={visible
      ? "flex min-h-0 h-[65%] shrink-0 flex-col border-b border-border bg-background"
      : "hidden"}>
      <div className="flex shrink-0 items-center gap-1 border-b border-border bg-dialog px-2">
        <button type="button" className={tool} disabled={!folder} aria-label="Toggle file explorer"
          title="Toggle file explorer" onClick={() => send("porthub-explorer")}><IconLayoutSidebar size={16}/></button>
        <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground" title={folder?.path}>
          {folder?.homeFallback ? "SSH home · " : ""}{folder?.path || "Files"}
        </span>
        <button type="button" className={tool} disabled={!folder} aria-label="Save active file"
          title="Save active file" onClick={() => send("porthub-save")}><IconDeviceFloppy size={16}/></button>
        <button type="button" className={tool} aria-label="Hide files" title="Hide files"
          onClick={onHide}><IconX size={16}/></button>
      </div>
      <iframe ref={frame} title="Terminal file explorer and editor" className="min-h-0 w-full flex-1 border-0"
        src={'/terminal-editor/index.html#session=' + encodeURIComponent(id)} />
    </section>
  );
}
