import { initialize, getService, ICommandService, IViewsService, IEditorService, IWorkingCopyService } from "@codingame/monaco-vscode-api";
import { URI } from "@codingame/monaco-vscode-api/vscode/vs/base/common/uri";
import { FileSystemProviderErrorCode, createFileSystemProviderError } from "@codingame/monaco-vscode-api/vscode/vs/platform/files/common/files";
import workbench from "@codingame/monaco-vscode-workbench-service-override";
import explorer from "@codingame/monaco-vscode-explorer-service-override";
import configuration from "@codingame/monaco-vscode-configuration-service-override";
import languages from "@codingame/monaco-vscode-languages-service-override";
import textmate from "@codingame/monaco-vscode-textmate-service-override";
import "@codingame/monaco-vscode-javascript-default-extension";
import "@codingame/monaco-vscode-typescript-basics-default-extension";
import "@codingame/monaco-vscode-rust-default-extension";
import "@codingame/monaco-vscode-python-default-extension";
import "@codingame/monaco-vscode-shellscript-default-extension";
import "@codingame/monaco-vscode-json-default-extension";
import "@codingame/monaco-vscode-markdown-basics-default-extension";
import "@codingame/monaco-vscode-html-default-extension";
import "@codingame/monaco-vscode-css-default-extension";
import theme from "@codingame/monaco-vscode-theme-service-override";
import "@codingame/monaco-vscode-theme-defaults-default-extension";
import { registerCustomProvider } from "@codingame/monaco-vscode-files-service-override";
import TextMateWorker from "@codingame/monaco-vscode-textmate-service-override/worker?worker";
import EditorWorker from "@codingame/monaco-vscode-api/workers/editor.worker?worker";
import { openTerminalPanel } from "./terminal-panel";
import "./material-icons";
import { enableExplorerDrop } from "./explorer-drop";
import { sshFiles } from "./provider";

window.MonacoEnvironment = { getWorker: (_, label) => label === "TextMateWorker" ? new TextMateWorker() : new EditorWorker() };
const status = document.querySelector("#status");

async function start() {
  const params = new URLSearchParams(location.hash.slice(1));
  const session = params.get("session");
  if (!session) throw Error("Open Files from a connected terminal.");
  async function request(payload) {
    const response = await fetch('/api/ssh-sessions/' + encodeURIComponent(session) + '/workspace', {
      method: "POST", cache: "no-store", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const result = await response.json();
    if (!response.ok) {
      const detail = result.detail || result.message || "File operation failed";
      if (/no such file|nosuchfile/i.test(detail)) throw createFileSystemProviderError(detail, FileSystemProviderErrorCode.FileNotFound);
      throw Error(detail);
    }
    return result;
  }
  const { path, homeFallback } = await request({op: "root"});
  const folderUri = URI.from({scheme: "ssh-terminal", path});
  // Prime the provider before Code opens the tree. A slow SSH listing should
  // keep the loading state visible, and a failed listing should offer Retry.
  const initial = new Map(await Promise.all(["stat", "list"].map(async op =>
    [op, await request({op, path})])));
  function fileRequest(payload) {
    if (payload.path === path && initial.has(payload.op)) {
      const result = initial.get(payload.op);
      initial.delete(payload.op);
      return Promise.resolve(result);
    }
    return request(payload);
  }
  let copies;
  registerCustomProvider(folderUri.scheme, sshFiles(fileRequest, path, uri => copies?.isDirty(uri)));
  await initialize({ ...workbench(), ...configuration(), ...explorer(), ...theme(), ...languages(), ...textmate() }, document.querySelector("main"), {
    workspaceProvider: {workspace: {folderUri}, trusted: false, open: async () => false},
    configurationDefaults: {
      "workbench.iconTheme": "material-icon-theme",
      "workbench.colorTheme": "Default Dark Modern",
      "workbench.startupEditor": "none",
      "workbench.activityBar.location": "hidden",
      "workbench.statusBar.visible": false,
      "workbench.layoutControl.enabled": false,
      "window.menuBarVisibility": "hidden",
      "window.commandCenter": false,
      "editor.minimap.enabled": false,
      "editor.experimental.asyncTokenization": false,
      "files.autoSave": "off",
      "files.hotExit": "off",
    },
  });
  const views = await getService(IViewsService);
  await openTerminalPanel(views, Number(params.get("terminalHeight")));
  await views.openView("workbench.explorer.fileView", false);
  await enableExplorerDrop(path);
  const commands = await getService(ICommandService);
  const editors = await getService(IEditorService);
  editors.onDidActiveEditorChange(() => {
    const file = editors.activeEditor?.resource;
    parent.postMessage({type: "porthub-active-file", path: file?.scheme === folderUri.scheme ? file.path : null}, location.origin);
    if (editors.activeEditor && matchMedia("(max-width: 640px)").matches && views.isViewVisible("workbench.explorer.fileView"))
      void commands.executeCommand("workbench.action.toggleSidebarVisibility");
  });
  const previous = params.get("file");
  if (previous?.startsWith(path.replace(/\/$/, "") + "/")) {
    const resource = folderUri.with({path: previous});
    const stat = await request({op: "stat", path: previous}).catch(() => null);
    if (stat?.type === 1) await editors.openEditor({resource, options: {pinned: true}}).catch(() => {});
  }
  copies = await getService(IWorkingCopyService);
  window.addEventListener("message", async event => {
    if (event.origin !== location.origin || event.source !== parent) return;
    if (event.data === "porthub-show" && !copies.hasDirty) {
      const current = await request({op: "root"}).catch(() => null);
      if (current && current.path !== path && !copies.hasDirty) location.reload();
    }
    if (event.data === "porthub-refresh-files") void commands.executeCommand("workbench.files.action.refreshFilesExplorer");
    if (event.data === "porthub-terminal") await views.openView("porthub.terminal", false);
    if (event.data === "porthub-save") void commands.executeCommand("workbench.action.files.save");
    if (event.data === "porthub-explorer") void commands.executeCommand("workbench.action.toggleSidebarVisibility");
  });
  status.remove();
  parent.postMessage({type: "porthub-folder", path, homeFallback}, location.origin);
}
start().catch(error => {
  status.textContent = error.message + " ";
  const retry = document.createElement("button");
  retry.textContent = "Retry";
  retry.onclick = () => location.reload();
  status.appendChild(retry);
});
