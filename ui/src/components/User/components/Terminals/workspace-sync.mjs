import { DEFAULT_FONT_SIZE, savedWorkspace } from "./layout.mjs";

export const emptyWorkspace = () => ({ layout: { groups: [], active: "catalog", sessionRefs: [] }, titles: {}, recent: {} });
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const object = value => value && typeof value === "object" && !Array.isArray(value);

// Persist stable workspace IDs, not the SSH connection IDs replaced on reconnect.
export function accountWorkspace(layout, sessions, titles, recent, newTerminalFontSize = DEFAULT_FONT_SIZE) {
  const saved = savedWorkspace(layout, sessions);
  const ids = new Map(saved.sessionRefs.map(s => [s.id, s.workspaceId || s.id]));
  const id = value => ids.get(value) || value;
  const keys = values => Object.fromEntries(Object.entries(values || {}).map(([key, value]) => [id(key), value]));
  return { layout: { ...saved, active: id(saved.active),
    ...(newTerminalFontSize !== DEFAULT_FONT_SIZE && { newTerminalFontSize }),
    groups: saved.groups.map(g => ({ ...g, id: id(g.id), focus: id(g.focus), ids: g.ids.map(id),
      ...(g.tiles && { tiles: g.tiles.map(t => typeof t === "string" ? id(t) : t) }),
      weights: keys(g.weights), sessionTitles: keys(g.sessionTitles) })),
    sessionRefs: saved.sessionRefs.map(s => ({ ...s, id: id(s.id) })) }, titles, recent };
}

function merge(base, local, remote, key = "") {
  if (equal(base, local)) return remote;
  if (equal(base, remote) || equal(local, remote)) return local;
  if (Array.isArray(local) && Array.isArray(remote) && ["groups", "sessionRefs", "ids"].includes(key)) {
    const identity = value => typeof value === "string" ? value : value.id;
    const before = new Map((base || []).map(v => [identity(v), v]));
    const ours = new Map(local.map(v => [identity(v), v]));
    const theirs = new Map(remote.map(v => [identity(v), v]));
    const orderChanged = !equal((base || []).map(identity).filter(id => ours.has(id)), local.map(identity).filter(id => before.has(id)));
    const order = [...(orderChanged ? ours.keys() : theirs.keys()), ...ours.keys(), ...theirs.keys()];
    return [...new Set(order)].flatMap(id => {
      // Deletion wins over a stale rename/resize. Independent new tabs survive.
      if (before.has(id) && (!ours.has(id) || !theirs.has(id))) return [];
      const value = !ours.has(id) ? theirs.get(id) : !theirs.has(id) ? ours.get(id) : merge(before.get(id), ours.get(id), theirs.get(id));
      return value === undefined ? [] : [value];
    });
  }
  if (object(local) && object(remote)) {
    return Object.fromEntries([...new Set([...Object.keys(base || {}), ...Object.keys(local), ...Object.keys(remote)])]
      .flatMap(k => { const v = merge(base?.[k], local[k], remote[k], k); return v === undefined ? [] : [[k, v]]; }));
  }
  return local;
}
export function mergeWorkspace(base, local, remote) {
  const value = structuredClone(merge(base, local, remote));
  if (!Array.isArray(value?.layout?.groups)) return value;
  const seen = new Set();
  value.layout.groups = value.layout.groups.map(g => ({ ...g, ids: g.ids.filter(id => !seen.has(id) && seen.add(id)) }))
    .filter(g => g.ids.length).map(g => ({ ...g, focus: g.ids.includes(g.focus) ? g.focus : g.ids[0] }));
  if (value.layout.active !== "catalog" && !value.layout.groups.some(g => g.id === value.layout.active)) value.layout.active = value.layout.groups[0]?.id || "catalog";
  return value;
}

// One writer per mounted view. Changes made during an in-flight save are retained;
// conflicts merge only local changes onto the latest account state, then retry.
export class WorkspaceSync {
  constructor({ read, write, changed, failed, mergeState = mergeWorkspace }) {
    Object.assign(this, { read, write, changed, failed, mergeState });
    this.closed = false; this.busy = false; this.revision = 0;
  }
  initialize(record, state) {
    this.revision = record.revision;
    this.initializing = record.revision === 0;
    this.base = record.state || state;
    this.local = state;
  }
  edit(state) {
    if (this.closed) return;
    this.local = state;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.sync(), 150);
  }
  async sync() {
    if (this.closed || this.busy || !this.local) return;
    this.busy = true;
    try {
      for (let attempt = 0; attempt < 4 && !this.closed; attempt++) {
        const current = await this.read();
        if (this.closed) return;
        if (current.revision !== this.revision) {
          const merged = this.mergeState(this.base, this.local, current.state || {});
          this.base = current.state || {}; this.revision = current.revision;
          this.initializing = false;
          if (!equal(this.local, merged)) { this.local = merged; this.changed(merged); }
        }
        if (!this.initializing && equal(this.base, this.local)) { this.failed(""); return; }
        const sent = this.local;
        let saved;
        try { saved = await this.write({ revision: this.revision, state: sent }); }
        catch (error) { if (error?.response?.status === 409) continue; throw error; }
        if (this.closed) return;
        this.base = saved.state; this.revision = saved.revision;
        this.initializing = false;
        this.failed("");
        if (equal(sent, this.local)) return;
      }
    } catch (error) {
      if (!this.closed) this.failed(error?.response?.status === 401 ? "Sign in again to sync your terminal workspace." : "Workspace sync interrupted. Changes will retry when connected.");
    } finally {
      this.busy = false;
      if (!this.closed && (this.initializing || !equal(this.base, this.local))) this.timer = setTimeout(() => this.sync(), 2000);
    }
  }
  close() { this.closed = true; clearTimeout(this.timer); }
}

// Remove obsolete browser copies after the account workspace loads successfully.
export function clearTerminalBrowserState(owner) {
  try {
    for (const prefix of ["porthub:ssh-layout:", "porthub:ssh-titles:", "porthub:ssh-recent:"])
      globalThis.localStorage.removeItem(prefix + owner);
  } catch {}
}
