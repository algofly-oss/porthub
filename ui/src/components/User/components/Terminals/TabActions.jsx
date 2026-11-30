import { useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  IconCopy,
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
  canDuplicate,
  canShare,
  onShare,
  onTmux,
  onDismiss,
  onRename,
  onDuplicate,
  onSplit,
  onNext,
  onClose,
}) {
  const element = useRef(null);
  const [tmuxOpen, setTmuxOpen] = useState(false);
  useLayoutEffect(() => {
    const node = element.current,
      bounds = node.getBoundingClientRect();
    node.style.left =
      Math.max(6, Math.min(menu.x, window.innerWidth - bounds.width - 6)) +
      "px";
    node.style.top =
      Math.max(6, Math.min(menu.y, window.innerHeight - bounds.height - 6)) +
      "px";
    if (!tmuxOpen) node.querySelector("button:not(:disabled)")?.focus();
  }, [menu, tmuxOpen]);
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
      document.removeEventListener("pointerdown", outside, true);
      window.removeEventListener("resize", onDismiss);
    };
  }, [onDismiss, menu.trigger]);
  const items = [
    [IconCopy, "Duplicate", onDuplicate, !canDuplicate],
    [IconPencil, "Rename", onRename],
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
      className="fixed z-[300] w-48 rounded-xl border border-border bg-dialog p-1.5 text-foreground shadow-lg"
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
      {onTmux && (
        <>
          <button
            type="button"
            role="menuitem"
            aria-haspopup="menu"
            aria-expanded={tmuxOpen}
            className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm hover:bg-accent focus-visible:bg-accent"
            onPointerEnter={event => { if (event.pointerType === "mouse") setTmuxOpen(true); }}
            onClick={() => setTmuxOpen(true)}
            onKeyDown={event => {
              if (event.key === "ArrowRight") { event.preventDefault(); setTmuxOpen(true); }
            }}
          >
            <IconTerminal2 size={15} className="text-muted-foreground" />
            tmux
            <IconChevronRight size={14} className="ml-auto text-muted-foreground" />
          </button>
          {tmuxOpen && (
            <div role="menu" aria-label="tmux" className="mb-1 ml-3 border-l border-border pl-1">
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
                  className="flex w-full items-center justify-between gap-2 rounded-md px-2 py-2 text-left text-sm hover:bg-accent focus-visible:bg-accent"
                  onClick={() => {
                    menu.trigger?.focus({ preventScroll: true });
                    onDismiss();
                    onTmux(key);
                  }}
                >
                  {label}
                  <kbd className="text-xs text-muted-foreground">Ctrl+B {key}</kbd>
                </button>
              ))}
            </div>
          )}
        </>
      )}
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
    </div>
  );
}
