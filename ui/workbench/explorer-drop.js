import { getService } from "@codingame/monaco-vscode-api";
import { IExplorerService } from "@codingame/monaco-vscode-api/vscode/vs/workbench/contrib/files/browser/files.service";
import { explorerFileContribRegistry } from "@codingame/monaco-vscode-api/vscode/vs/workbench/contrib/files/browser/explorerFileContrib";
import { FileDragAndDrop } from "@codingame/monaco-vscode-api/vscode/vs/workbench/contrib/files/browser/views/explorerViewer";

// The tree recycles rows and can compress several folders into one row.
const resources = new WeakMap();
explorerFileContribRegistry.register({create(_, container) {
  return {setResource(uri) { resources.set(container, uri); }, dispose() { resources.delete(container); }};
}});

export async function enableExplorerDrop(root) {
  const explorer = await getService(IExplorerService);
  let highlight;
  function clear() {
    highlight?.classList.remove("porthub-drop-folder");
    highlight = null;
  }
  function target(event) {
    const tree = event.target.closest?.(".explorer-folders-view");
    if (!tree || !Array.from(event.dataTransfer?.types || []).includes("Files")) return;
    const row = event.target.closest(".monaco-list-row");
    if (!row) return {element: tree, path: root};
    const uri = resources.get(row.querySelector(".monaco-tl-contents"));
    const item = uri && explorer.findClosest(uri);
    if (!item) return;
    const pointed = FileDragAndDrop.getCompressedStatFromDragEvent(item, event);
    return {element: row, path: (pointed.isDirectory ? pointed : pointed.parent)?.resource.path};
  }
  document.addEventListener("dragover", event => {
    const folder = target(event);
    clear();
    if (!folder?.path) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    event.dataTransfer.dropEffect = "copy";
    highlight = folder.element;
    highlight.classList.add("porthub-drop-folder");
  }, true);
  document.addEventListener("dragleave", clear, true);
  document.addEventListener("drop", event => {
    const folder = target(event);
    clear();
    if (!folder?.path) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    parent.postMessage({type: "porthub-explorer-upload", directory: folder.path,
      files: Array.from(event.dataTransfer.files),
      hasDirectory: Array.from(event.dataTransfer.items).some(item => item.webkitGetAsEntry?.()?.isDirectory)},
      location.origin);
  }, true);
}
