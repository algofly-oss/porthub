// Rasterize an isolated tab, not the live tab and its ancestor backgrounds.
// clip-path also clips the drag bitmap: border-radius alone can leave opaque
// rectangular corners in Chromium's native drag snapshot.
export function tabDragPreview(tab) {
  const preview = tab.cloneNode(true);
  const style = getComputedStyle(tab);
  const bounds = tab.getBoundingClientRect();
  preview.querySelectorAll("[data-tab-insertion]").forEach(node => node.remove());
  preview.querySelectorAll("[id]").forEach(node => node.removeAttribute("id"));
  preview.removeAttribute("id");
  preview.removeAttribute("data-tab-slot");
  preview.dataset.tabDragPreview = "";
  preview.setAttribute("aria-hidden", "true");
  preview.inert = true;
  Object.assign(preview.style, {
    position: "fixed",
    left: "-10000px",
    top: "0",
    width: `${bounds.width}px`,
    minWidth: `${bounds.width}px`,
    maxWidth: `${bounds.width}px`,
    height: `${bounds.height}px`,
    margin: "0",
    background: style.backgroundColor,
    color: style.color,
    font: style.font,
    borderRadius: style.borderRadius,
    clipPath: `inset(0 round ${style.borderRadius})`,
    overflow: "hidden",
    boxShadow: "none",
    isolation: "isolate",
    pointerEvents: "none",
  });
  tab.ownerDocument.body.appendChild(preview);
  return preview;
}
