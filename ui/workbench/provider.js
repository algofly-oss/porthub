import { Event } from "@codingame/monaco-vscode-api/vscode/vs/base/common/event";
import {
  FileSystemProviderCapabilities as Cap,
  FileSystemProviderErrorCode as Code,
  createFileSystemProviderError as failure,
} from "@codingame/monaco-vscode-api/vscode/vs/platform/files/common/files";

function encode(bytes) {
  let binary = "";
  for (let start = 0; start < bytes.length; start += 32768) {
    binary += String.fromCharCode(...bytes.subarray(start, start + 32768));
  }
  return btoa(binary);
}

export function sshFiles(request, root, isDirty) {
  const revisions = new Map();
  function path(uri) {
    if (uri.path !== root && !uri.path.startsWith(root.replace(/\/$/, "") + "/")) {
      throw failure("Outside the opened folder", Code.FileNotFound);
    }
    return uri.path;
  }
  const unsupported = () => { throw failure("Use the terminal for this file operation", Code.NoPermissions); };
  return {
    capabilities: Cap.FileReadWrite | Cap.PathCaseSensitive,
    onDidChangeCapabilities: Event.None,
    onDidChangeFile: Event.None,
    watch: () => ({ dispose() {} }),
    stat: uri => request({op: "stat", path: path(uri)}),
    readdir: async uri => (await request({op: "list", path: path(uri)})).entries,
    async readFile(uri) {
      const name = path(uri);
      const file = await request({op: "read", path: name});
      if (!isDirty(uri) || !revisions.has(name)) revisions.set(name, file.revision);
      return Uint8Array.from(atob(file.data), char => char.charCodeAt(0));
    },
    async writeFile(uri, bytes) {
      const name = path(uri);
      const revision = revisions.get(name);
      if (!revision) throw failure("Open an existing file before saving", Code.NoPermissions);
      const result = await request({op: "save", path: name, revision, data: encode(bytes)});
      revisions.set(name, result.revision);
    },
    mkdir: unsupported, delete: unsupported, rename: unsupported,
  };
}
