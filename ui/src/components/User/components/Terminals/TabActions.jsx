import { useEffect, useLayoutEffect, useRef } from "react";
import {
  IconCopy,
  IconShare,
  IconPencil,
  IconColumns2,
  IconFocus2,
  IconX,
} from "@tabler/icons-react";

export default function TabActions({
  menu,
  group,
  canDuplicate,
  canShare,
  onShare,
  onDismiss,
  onRename,
  onDuplicate,
  onSplit,
  onNext,
  onClose,
}) {
  const element = useRef(null);
  useLayoutEffect(() => {
    const node = element.current,
      bounds = node.getBoundingClientRect();
    node.style.left =
      Math.max(6, Math.min(menu.x, window.innerWidth - bounds.width - 6)) +
      "px";
    node.style.top =
      Math.max(6, Math.min(menu.y, window.innerHeight - bounds.height - 6)) +
      "px";
    node.querySelector("button:not(:disabled)")?.focus();
  }, [menu]);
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
