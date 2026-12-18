import { IContextViewService } from "@codingame/monaco-vscode-api/vscode/vs/platform/contextview/browser/contextView.service";
import { registerCustomView, ViewContainerLocation, Parts } from "@codingame/monaco-vscode-workbench-service-override";
import { IWorkbenchLayoutService, IQuickInputService, getService } from "@codingame/monaco-vscode-api";

export async function openTerminalPanel(views, initialHeight) {
  const layout = await getService(IWorkbenchLayoutService);
  const id = "porthub.terminal";
  // The live terminal sits above the iframe. Cut a matching hole in that
  // overlay so context menus inside the frame can paint and receive clicks.
  const context = (await getService(IContextViewService)).getContextViewElement();
  function menuClip(panel) {
    const menu = context.getBoundingClientRect();
    if (!menu.width || !menu.height || menu.right <= panel.left || menu.bottom <= panel.top ||
        menu.left >= panel.right || menu.top >= panel.bottom) return;
    const x = Math.floor(menu.left - panel.left);
    const y = Math.floor(menu.top - panel.top);
    const r = Math.ceil(menu.right - panel.left);
    const b = Math.ceil(menu.bottom - panel.top);
    return `polygon(evenodd, 0 0, 100% 0, 100% 100%, 0 100%, 0 0,
      ${x}px ${y}px, ${r}px ${y}px, ${r}px ${b}px, ${x}px ${b}px, ${x}px ${y}px)`;
  }
  new ResizeObserver(report).observe(context);
  new MutationObserver(report).observe(context, {attributes: true, attributeFilter: ["style"]});
  let body;
  function report() {
    const rect = body?.getBoundingClientRect();
    const visible = rect?.width > 0 && rect.height > 0 && views.isViewVisible(id);
    parent.postMessage({type: "porthub-terminal-bounds", bounds: visible
      ? {left: rect.left, top: rect.top, width: rect.width, height: rect.height, clipPath: menuClip(rect)}
      : null}, location.origin);
  }
  let shells = [];
  const tabs = document.createElement("div");
  tabs.className = "porthub-shell-tabs";
  tabs.hidden = true;
  tabs.setAttribute("role", "group");
  tabs.setAttribute("aria-label", "Terminal sessions");
  const selectShell = id => parent.postMessage({type: "porthub-select-terminal", id}, location.origin);
  // Register in the workbench realm. WebKit can attribute callbacks created
  // inside the parent message handler to the parent, failing the source check.
  tabs.addEventListener("click", event => {
    const shellId = event.target.closest("button[data-shell-id]")?.dataset.shellId;
    if (shellId) selectShell(shellId);
  });
  window.addEventListener("message", event => {
    if (event.source !== parent || event.origin !== location.origin || event.data?.type !== "porthub-panel-shells") return;
    const next = event.data.shells;
    if (next.length === shells.length && next.every((shell, i) =>
      shell.id === shells[i].id && shell.label === shells[i].label && shell.active === shells[i].active)) return;
    shells = next;
    tabs.hidden = shells.length < 2;
    const focused = tabs.contains(document.activeElement) ? document.activeElement.dataset.shellId : null;
    tabs.replaceChildren(...shells.map(shell => {
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.shellId = shell.id;
      button.textContent = shell.label;
      button.title = shell.label;
      button.setAttribute("aria-pressed", String(shell.active));
      return button;
    }));
    [...tabs.children].find(button => button.dataset.shellId === focused)?.focus();
    tabs.querySelector('[aria-pressed="true"]')?.scrollIntoView({block: "nearest", inline: "nearest"});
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
          if (selected) selectShell(selected.id);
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
  document.querySelector(".part.panel > .title")?.prepend(tabs);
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
