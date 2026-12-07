import { registerCustomView, ViewContainerLocation, Parts } from "@codingame/monaco-vscode-workbench-service-override";
import { IWorkbenchLayoutService, IQuickInputService, getService } from "@codingame/monaco-vscode-api";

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
  let shells = [];
  window.addEventListener("message", event => {
    if (event.source === parent && event.origin === location.origin && event.data?.type === "porthub-panel-shells")
      shells = event.data.shells;
  });
  registerCustomView({
    id, name: "Terminal", location: ViewContainerLocation.Panel, canMoveView: false,
    actions: [
      {id: "porthub.newTerminal", title: "New terminal on this machine", icon: "add", order: 1,
        run: () => parent.postMessage({type: "porthub-new-terminal"}, location.origin)},
      {id: "porthub.switchTerminal", title: "Switch terminal", icon: "listSelection", order: 2,
        async run() {
          const picker = await getService(IQuickInputService);
          const selected = await picker.pick(shells, {placeHolder: "Switch terminal", activeItem: shells.find(shell => shell.active)});
          if (selected) parent.postMessage({type: "porthub-select-terminal", id: selected.id}, location.origin);
        }},
    ],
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
