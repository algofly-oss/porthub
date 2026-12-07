import { registerCustomView, ViewContainerLocation, Parts } from "@codingame/monaco-vscode-workbench-service-override";
import { IWorkbenchLayoutService, getService } from "@codingame/monaco-vscode-api";

export async function openTerminalPanel(views, initialHeight) {
  const layout = await getService(IWorkbenchLayoutService);
  const id = "porthub.terminal";
  let body;
  function report() {
    const rect = body?.getBoundingClientRect();
    const visible = rect?.width > 0 && rect.height > 0 && views.isViewVisible(id);
    parent.postMessage({type: "porthub-terminal-bounds", bounds: visible
      ? {left: rect.left, top: rect.top, width: rect.width, height: rect.height}
      : null}, location.origin);
  }
  registerCustomView({
    id, name: "Terminal", location: ViewContainerLocation.Panel, canMoveView: false,
    renderBody(container) {
      body = container;
      body.style.height = "100%";
      const observer = new ResizeObserver(report);
      observer.observe(body);
      return {dispose: () => observer.disconnect()};
    },
  });
  await views.openView(id, false);
  const part = Parts.PANEL_PART;
  layout.setPanelAlignment("center");
  if (initialHeight > 0 && initialHeight < 1) {
    layout.setSize(part, {...layout.getSize(part), height: Math.round(innerHeight * initialHeight)});
  }
  layout.onDidLayoutMainContainer(report);
  views.onDidChangeViewVisibility(() => requestAnimationFrame(report));
  // Keep a drag on the workbench sash even when the pointer crosses the live
  // terminal, which is rendered by the host page above this iframe.
  document.addEventListener("pointerdown", event => {
    const sash = event.target.closest?.(".monaco-sash");
    if (!sash || !event.isPrimary || event.button !== 0) return;
    sash.setPointerCapture(event.pointerId);
    sash.addEventListener("lostpointercapture", () => requestAnimationFrame(() => {
      if (innerHeight && layout.isVisible(part)) parent.postMessage({
        type: "porthub-terminal-resized", ratio: layout.getSize(part).height / innerHeight,
      }, location.origin);
    }), {once: true});
  }, true);
  report();
}
