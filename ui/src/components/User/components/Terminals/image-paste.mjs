export const IMAGE_LIMIT = 50 * 1024 * 1024;
const imageTypes = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);

export function isPasteKey(event) {
  return !event.altKey && !event.isComposing && event.key.toLowerCase() === "v" &&
    (event.ctrlKey || event.metaKey);
}

// Keep binary clipboard contents out of the terminal byte stream. A completed
// upload is delivered as one bracketed paste, which Codex recognizes as an image.
export function attachImagePaste(element, { upload, paste, status, signal }) {
  let busy = false;
  async function image(file) {
    if (busy) { status("An image is already uploading."); return; }
    if (!file?.size || file.size > IMAGE_LIMIT) { status("Images must be 50 MB or smaller."); return; }
    if (!imageTypes.has(file.type)) { status("Choose a PNG, JPEG, WebP or GIF image."); return; }
    busy = true;
    status("Pasting image…");
    try {
      const path = await upload(file);
      if (signal.aborted) return;
      if (typeof path !== "string" || !path || /[\r\n\x00\x1b]/.test(path)) throw Error("Invalid image transfer response.");
      paste(path);
      status("");
    } catch (error) {
      if (!signal.aborted) status(error.message || "Image paste failed. Please try again.");
    } finally { busy = false; }
  }
  element.addEventListener("paste", event => {
    const files = Array.from(event.clipboardData?.items || [])
      .filter(item => item.kind === "file" && item.type.startsWith("image/"));
    if (!files.length) return; // Normal text stays with xterm's paste handling.
    event.preventDefault();
    event.stopImmediatePropagation();
    if (files.length > 1) { status("Paste one image at a time."); return; }
    void image(files[0].getAsFile());
  }, { capture: true, signal });
  // macOS normally uses Command+V. Also support Ctrl+V here without sending
  // Codex's X11 clipboard shortcut to the remote host.
  element.addEventListener("keydown", event => {
    if (!isPasteKey(event) || !event.ctrlKey || event.metaKey ||
        !/Mac|iPhone|iPad/.test(navigator.platform)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (!navigator.clipboard?.read) { status("Use Command+V to paste from this browser."); return; }
    void navigator.clipboard.read().then(async items => {
      if (signal.aborted) return;
      const item = items.find(item => item.types.some(type => imageTypes.has(type)));
      if (item) return image(await item.getType(item.types.find(type => imageTypes.has(type))));
      const text = items.find(item => item.types.includes("text/plain"));
      if (text) {
        const value = await (await text.getType("text/plain")).text();
        if (!signal.aborted) paste(value);
      }
    }).catch(() => {if (!signal.aborted) status("Clipboard access was denied. Use Command+V.");});
  }, { capture: true, signal });

  const picker = document.createElement("input");
  picker.type = "file";
  picker.accept = [...imageTypes].join(",");
  picker.hidden = true;
  picker.addEventListener("change", () => {
    const file = picker.files?.[0];
    picker.value = "";
    if (file) void image(file);
  }, { signal });
  element.appendChild(picker);
  signal.addEventListener("abort", () => picker.remove(), { once: true });
  return () => { if (!signal.aborted) picker.click(); };
}
