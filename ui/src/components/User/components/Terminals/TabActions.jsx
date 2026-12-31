import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  IconCopy,
  IconDeviceFloppy,
  IconLayoutSidebar,
  IconFolder,
  IconPhoto,
  IconMicrophone,
  IconPlayerStop,
  IconShare,
  IconPencil,
  IconColumns2,
  IconFocus2,
  IconX,
  IconTerminal2,
  IconChevronRight,
} from "@tabler/icons-react";

export default function TabActions({
  menu,
  group,
  shellId = group.focus,
  mobileFontControls,
  canDuplicate,
  canShare,
  onShare,
  onUploadImage,
  dictation,
  onFiles,
  editorOpen,
  onEditorCommand,
  onTmux,
  onDismiss,
  onRename,
  onDuplicate,
  onSplit,
  onNext,
  onClose,
}) {
  const element = useRef(null);
  const tmuxMenu = useRef(null);
  const tmuxTrigger = useRef(null);
  const tmuxLeaveTimer = useRef(null);
  const compact = window.matchMedia("(max-width: 639.98px)").matches;
  const [tmuxOpen, setTmuxOpen] = useState(false);
  const [tmuxSession, setTmuxSession] = useState(null);
  const canTmux = Boolean(onTmux);
  const tmuxActive = canTmux && tmuxSession === shellId;
  useEffect(() => {
    setTmuxSession(null);
    setTmuxOpen(false);
    if (!canTmux) return;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4500);
    fetch(`/api/ssh-sessions/${encodeURIComponent(shellId)}/tmux`, {
      signal: controller.signal,
      cache: "no-store",
    }).then(response => response.ok ? response.json() : null).then(status => {
      if (!controller.signal.aborted && status?.active === true) setTmuxSession(shellId);
    }).catch(() => {}).finally(() => clearTimeout(timeout));
    return () => { controller.abort(); clearTimeout(timeout); };
  }, [shellId, menu, canTmux]);
  useLayoutEffect(() => {
    const node = element.current,
      bounds = node.getBoundingClientRect();
    node.style.left =
      Math.max(6, Math.min(menu.x, window.innerWidth - bounds.width - 6)) +
      "px";
    node.style.top =
      Math.max(6, Math.min(menu.y, window.innerHeight - bounds.height - 6)) +
      "px";
    if (tmuxActive && tmuxOpen && !compact && tmuxMenu.current) {
      const submenu = tmuxMenu.current;
      const trigger = tmuxTrigger.current.getBoundingClientRect();
      let parent = node.getBoundingClientRect();
      const size = submenu.getBoundingClientRect();
      const gap = 6;
      let left = parent.right + gap;
      if (left + size.width > window.innerWidth - 6) {
        left = parent.left - size.width - gap;
        if (left < 6) {
          node.style.left = "6px";
          parent = node.getBoundingClientRect();
          left = parent.right + gap;
        }
      }
      submenu.style.left = left + "px";
      submenu.style.top = Math.max(6, Math.min(trigger.top - 6, window.innerHeight - size.height - 6)) + "px";
    }
    if (!tmuxOpen && !node.contains(document.activeElement)) node.querySelector("button:not(:disabled)")?.focus();
  }, [menu, tmuxOpen, tmuxActive]);
  useEffect(() => {
    const outside = (event) => {
      if (!element.current?.contains(event.target)) {
        menu.trigger?.focus({ preventScroll: true });
        onDismiss();
      }
    };
    document.addEventListener("pointerdown", outside, true);
    window.addEventListener("resize", onDismiss);
    return () => {
      clearTimeout(tmuxLeaveTimer.current);
      document.removeEventListener("pointerdown", outside, true);
      window.removeEventListener("resize", onDismiss);
    };
  }, [onDismiss, menu.trigger]);
  const items = [
    [IconFolder, editorOpen ? "Hide files" : "Files", onFiles, !onFiles],
    ...(editorOpen ? [
      [IconDeviceFloppy, "Save active file", () => onEditorCommand("porthub-save")],
      [IconLayoutSidebar, "Toggle file explorer", () => onEditorCommand("porthub-explorer")],
      [IconTerminal2, "Show terminal panel", () => onEditorCommand("porthub-terminal")],
    ] : []),
    [IconCopy, "Duplicate", onDuplicate, !canDuplicate],
    [IconPencil, "Rename", onRename],
    ...(dictation ? [[
      dictation.active ? IconPlayerStop : IconMicrophone,
      dictation.label,
      dictation.toggle,
      dictation.disabled,
    ]] : []),
    [IconPhoto, "Upload image", onUploadImage, !onUploadImage],
    [IconShare, "Share terminal", onShare, !canShare],
  ];
  if (group.ids.length > 1)
    items.push([
      group.split ? IconFocus2 : IconColumns2,
      group.split ? "Focus view" : "Split view",
      onSplit,
    ]);
  if (group.ids.length > 1 && !group.split)
    items.push([IconColumns2, "Next pane", onNext]);
  items.push([
    IconX,
    group.ids.length > 1 ? "Close focused session" : "Close",
    onClose,
  ]);
  return (
    <div
      ref={element}
      role="menu"
      aria-label="Tab actions"
      className={`fixed z-[300] ${compact && tmuxOpen ? "w-72" : "w-52"} max-w-[calc(100vw-12px)] max-sm:max-h-[calc(100dvh-12px)] max-sm:overflow-y-auto rounded-xl border border-border bg-dialog p-1.5 text-foreground shadow-lg`}
      onKeyDown={(e) => {
        if (e.key === "Escape" || e.key === "Tab") {
          if (e.key === "Escape") e.preventDefault();
          onDismiss();
          menu.trigger?.focus();
          return;
        }
        if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
        e.preventDefault();
        const buttons = [
            ...element.current.querySelectorAll("button:not(:disabled)"),
          ],
          index = buttons.indexOf(document.activeElement);
        buttons[
          e.key === "Home"
            ? 0
            : e.key === "End"
              ? buttons.length - 1
              : (index + (e.key === "ArrowUp" ? -1 : 1) + buttons.length) %
                buttons.length
        ]?.focus();
      }}
    >
        <div
          onPointerEnter={() => clearTimeout(tmuxLeaveTimer.current)}
          onPointerLeave={event => {
            if (event.pointerType === "mouse" && !compact) {
              clearTimeout(tmuxLeaveTimer.current);
              tmuxLeaveTimer.current = setTimeout(() => setTmuxOpen(false), 350);
            }
          }}
        >
          <button
            ref={tmuxTrigger}
            type="button"
            role="menuitem"
            aria-haspopup="menu"
            disabled={!tmuxActive}
            aria-expanded={tmuxActive && tmuxOpen}
            className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm enabled:hover:bg-accent focus-visible:bg-accent disabled:opacity-50"
            onPointerEnter={event => { if (tmuxActive && event.pointerType === "mouse") setTmuxOpen(true); }}
            onClick={() => setTmuxOpen(true)}
            onKeyDown={event => {
              if (event.key === "ArrowRight") { event.preventDefault(); setTmuxOpen(true); }
            }}
          >
            <IconTerminal2 size={15} className="text-muted-foreground" />
            tmux
            <IconChevronRight size={14} className="ml-auto text-muted-foreground" />
          </button>
          {tmuxActive && tmuxOpen && (
            <div ref={tmuxMenu} role="menu" aria-label="tmux"
              className={compact
                ? "mb-1 mt-1 rounded-lg bg-accent/40 p-1"
                : "fixed z-[301] w-64 rounded-xl border border-border bg-dialog p-1.5 shadow-lg"}
              onKeyDown={event => {
                if (event.key === "ArrowLeft" || event.key === "Escape") {
                  event.preventDefault(); event.stopPropagation(); setTmuxOpen(false); tmuxTrigger.current?.focus();
                }
              }}
            >
              {!compact && <>
                <span aria-hidden="true" className="absolute inset-y-0 -left-3 w-3" />
                <span aria-hidden="true" className="absolute inset-y-0 -right-3 w-3" />
              </>}
              {[
                ["Detach", "d"],
                ["Previous window", "p"],
                ["Next window", "n"],
                ["New window", "c"],
              ].map(([label, key]) => (
                <button
                  key={key}
                  type="button"
                  role="menuitem"
                  className="flex w-full items-center justify-between gap-4 whitespace-nowrap rounded-md px-3 py-2.5 text-left text-sm hover:bg-accent focus-visible:bg-accent"
                  onClick={() => {
                    menu.trigger?.focus({ preventScroll: true });
                    onDismiss();
                    onTmux(key);
                  }}
                >
                  {label}
                  <kbd className="shrink-0 font-mono text-[11px] text-muted-foreground">Ctrl+B {key}</kbd>
                </button>
              ))}
            </div>
          )}
        </div>
      {items.map(([Icon, name, action, disabled]) => (
        <button
          type="button"
          role="menuitem"
          key={name}
          disabled={disabled}
          className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm hover:bg-accent focus-visible:bg-accent disabled:opacity-50"
          onClick={() => {
            menu.trigger?.focus({ preventScroll: true });
            onDismiss();
            action();
          }}
        >
          <Icon size={15} className="text-muted-foreground" />
          {name}
        </button>
      ))}
      {(compact || window.matchMedia("(hover: none)").matches) && mobileFontControls}
    </div>
  );
}
