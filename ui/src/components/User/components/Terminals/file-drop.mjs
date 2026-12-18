const LIMIT = 50 * 1024 * 1024;

// File drops are independent of clipboard paste, and never execute shell commands.
export function attachFileDrop(element, { url, headers = {}, paste, ready, canWrite = true, signal, listen = true, onUploaded }) {
  let busy = false, active, job, dismissTimer, chooser;
  const panel = document.createElement("div");
  panel.dataset.terminalUpload = "";
  panel.className = "absolute bottom-3 right-3 z-30 w-80 max-w-[calc(100%-1.5rem)] rounded-lg bg-surface p-3 text-sm text-foreground shadow-lg";
  panel.hidden = true;
  const row = document.createElement("div"); row.className = "flex items-center justify-between gap-3";
  const title = document.createElement("span"); title.className = "min-w-0 truncate font-medium";
  const cancel = document.createElement("button"); cancel.type = "button"; cancel.className = "shrink-0 rounded px-2 py-1 text-xs text-muted-foreground outline-none hover:bg-accent hover:text-foreground";
  row.append(title, cancel);
  const message = document.createElement("p"); message.className = "mt-1 break-words text-xs leading-5 text-muted-foreground"; message.setAttribute("role", "status");
  const progress = document.createElement("progress"); progress.max = 100; progress.value = 0; progress.className = "mt-2 h-1.5 w-full accent-primary"; progress.setAttribute("aria-label", "File upload progress");
  panel.append(row, message, progress); element.append(panel);
  function show(name, detail, percent) {
    clearTimeout(dismissTimer); panel.hidden = false; title.textContent = name; message.textContent = detail;
    progress.hidden = percent === undefined; if (percent !== undefined) progress.value = percent;
    cancel.textContent = busy ? "Cancel" : "Dismiss";
  }
  cancel.onclick = () => { if (busy) active?.abort(); else panel.hidden = true; };
  async function call(action, body, options = {}) {
    const query = new URLSearchParams({ action, ...(job ? { id: job } : {}), ...options });
    const response = await fetch(`${url}?${query}`, { method: "POST", headers, body, signal: active.signal });
    const data = await response.json().catch(() => null);
    if (!response.ok) throw Error(data?.detail || "File upload failed. Please try again.");
    return data;
  }
  async function folder() {
    show("Choose upload folder", "The current directory could not be detected. Enter an absolute path on this SSH host.");
    const form = document.createElement("form"); form.className = "mt-2 space-y-2";
    const input = document.createElement("input"); input.required = true; input.placeholder = "/home/user/project"; input.setAttribute("aria-label", "Remote upload directory");
    input.className = "h-10 w-full rounded-lg border-0 bg-control px-3 text-sm outline-none ring-0 focus:outline-none focus:ring-0";
    const submit = document.createElement("button"); submit.type = "submit"; submit.textContent = "Upload here"; submit.className = "h-10 rounded-lg bg-primary px-3 text-sm text-white outline-none hover:bg-primary-hover";
    form.append(input, submit); panel.append(form); input.focus();
    return new Promise((resolve, reject) => {
      const abort = () => { form.remove(); chooser = null; reject(new DOMException("Cancelled", "AbortError")); };
      chooser = abort;
      active.signal.addEventListener("abort", abort, { once: true });
      form.onsubmit = event => {
        event.preventDefault();
        if (!input.value.startsWith("/")) { input.setCustomValidity("Enter an absolute remote path beginning with /"); input.reportValidity(); return; }
        active.signal.removeEventListener("abort", abort); chooser = null; form.remove(); resolve(input.value);
      };
      input.oninput = () => input.setCustomValidity("");
    });
  }
  async function upload(files, directory, hasDirectory) {
    if (hasDirectory) { show("Folder upload unavailable", "Drop individual files, or upload the folder as a ZIP file."); return; }
    if (!files.length) return;
    if (!canWrite) { show("View-only terminal", "Write access is required to upload files."); return; }
    if (busy) return;
    if (!ready()) { show("Terminal not connected", "Wait for the terminal to connect before uploading."); return; }
    if (files.length > 32) { show("Too many files", "Drop up to 32 files at a time."); return; }
    busy = true; active = new AbortController();
    let lastPath = "";
    try {
      for (const [index, file] of files.entries()) {
        job = null;
        if (file.size > LIMIT) throw Error(`${file.name} is larger than the 50 MB limit.`);
        const caption = files.length > 1 ? `${file.name} (${index + 1}/${files.length})` : file.name;
        show(caption, "Preparing upload…", 0);
        let info;
        try { info = await call("begin", JSON.stringify({ name: file.name, size: file.size, ...(directory && {directory, explorer: true}) })); }
        catch (error) {
          if (!error.message.startsWith("DIRECTORY_REQUIRED:")) throw error;
          const directory = await folder();
          info = await call("begin", JSON.stringify({ name: file.name, size: file.size, directory }));
        }
        job = info.id;
        let next = 0, transferred = 0;
        const count = Math.ceil(file.size / info.chunkSize);
        const destination = info.attachment ? `Attaching to ${info.application}…` : `Uploading to ${info.directory}`;
        show(caption, destination, 0);
        async function worker() {
          while (next < count) {
            active.signal.throwIfAborted();
            const part = next++, chunk = file.slice(part * info.chunkSize, Math.min(file.size, (part + 1) * info.chunkSize));
            for (let attempt = 0; ; attempt++) {
              try { await call("chunk", chunk, { part: String(part) }); break; }
              catch (error) {
                if (attempt >= 2 || active.signal.aborted) throw error;
                await new Promise(resolve => setTimeout(resolve, 300 * (attempt + 1)));
              }
            }
            active.signal.throwIfAborted();
            transferred += chunk.size;
            show(caption, destination, file.size ? Math.floor(transferred / file.size * 95) : 95);
          }
        }
        const workers = Array.from({ length: Math.min(4, info.parallel, Math.max(1, count)) }, worker);
        try { await Promise.all(workers); }
        catch (error) { active.abort(); await Promise.allSettled(workers); throw error; }
        show(caption, "Finishing upload…", 95);
        const result = await call("finish");
        job = null; lastPath = result.path;
        onUploaded?.();
        if (result.attach) {
          if (!ready()) throw Error("Image uploaded, but the terminal disconnected before it could be attached.");
          if (typeof result.path !== "string" || /[\r\n\x00\x1b]/.test(result.path)) throw Error("Invalid attachment response.");
          paste(result.path);
        }
        if (result.temporary && !result.attach) {
          busy = false; show("Image uploaded", "The active program changed. The image is in temporary storage: " + result.path); return;
        }
      }
      busy = false; show(files.length === 1 ? "Upload complete" : `${files.length} files uploaded`, lastPath, 100);
      dismissTimer = setTimeout(() => { panel.hidden = true; }, 6000);
    } catch (error) {
      active.abort(); busy = false;
      show(error.name === "AbortError" ? "Upload cancelled" : "Upload failed", error.name === "AbortError" ? "The incomplete file will be removed." : error.message);
    } finally {
      if (job) {
        const query = new URLSearchParams({ action: "cancel", id: job });
        void fetch(`${url}?${query}`, { method: "POST", headers }).catch(() => {});
        job = null;
      }
      busy = false;
    }
  }
  if (listen) element.addEventListener("dragover", event => {
    if (Array.from(event.dataTransfer?.types || []).includes("Files")) { event.preventDefault(); event.stopPropagation(); event.dataTransfer.dropEffect = canWrite ? "copy" : "none"; }
  }, { signal, capture: true });
  if (listen) element.addEventListener("drop", event => {
    if (!Array.from(event.dataTransfer?.types || []).includes("Files")) return;
    event.preventDefault(); event.stopImmediatePropagation();
    if (Array.from(event.dataTransfer.items || []).some(item => item.webkitGetAsEntry?.()?.isDirectory)) { show("Folder upload unavailable", "Drop individual files, or upload the folder as a ZIP file."); return; }
    const files = Array.from(event.dataTransfer.files || []);
    if (files.length) void upload(files);
  }, { signal, capture: true });
  signal.addEventListener("abort", () => { active?.abort(); chooser?.(); clearTimeout(dismissTimer); panel.remove(); }, { once: true });
  return upload;
}
