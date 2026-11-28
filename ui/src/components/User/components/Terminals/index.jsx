import { Fragment, useEffect, useRef, useState } from "react";
import axios from "axios";
import {
  IconArrowBarToRight,
  IconColumns2,
  IconFocus2,
  IconPlus,
  IconPencil,
  IconSearch,
  IconSettings,
  IconTerminal2,
  IconX,
} from "@tabler/icons-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import SearchDropdown from "@/components/ui/search-dropdown";

import SshHostEditor, { errorText } from "./SshHostEditor";
import SessionPane from "./SessionPane";
import { restoreLayout, moveGroup, detach } from "./layout.mjs";

const base = "/api/ssh-sessions";
const empty = { groups: [], active: null };
function newRequestId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = Array.from(bytes, (n) => n.toString(16).padStart(2, "0")).join(
    "",
  );
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join("-");
}
function IconButton({ label, children, ...props }) {
  return (
    <Button
      type="button"
      size="icon"
      variant="ghost"
      title={label}
      aria-label={label}
      {...props}
    >
      {children}
    </Button>
  );
}
export default function Terminals({ owner }) {
  const key = owner && "porthub:ssh-layout:" + owner;
  const [query, setQuery] = useState(""),
    [sidebar, setSidebar] = useState(false);
  const [hosts, setHosts] = useState([]),
    [machines, setMachines] = useState([]);
  const filteredHosts = hosts.filter((h) =>
    [h.name, h.host, h.username].some((v) =>
      String(v || "")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
    ),
  );
  const [sessions, setSessions] = useState([]),
    [layout, setLayout] = useState(empty),
    [ready, setReady] = useState(false),
    [retry, setRetry] = useState(0);
  const [error, setError] = useState(""),
    [connecting, setConnecting] = useState(false);
  const [settings, setSettings] = useState(null),
    [challenge, setChallenge] = useState(null),
    [ending, setEnding] = useState(null);
  const [rename, setRename] = useState(null);
  const [drop, setDrop] = useState(null),
    pendingRequests = useRef(new Map()),
    tabstrip = useRef(null),
    resize = useRef(null),
    area = useRef(null);
  useEffect(() => {
    let active = true;
    setReady(false);
    setError("");
    Promise.all([axios.get(base), axios.get("/api/ssh-hosts")])
      .then(([{ data }, { data: catalog }]) => {
        if (!active) return;
        setHosts(catalog.hosts);
        setMachines(catalog.machines);
        let saved;
        try {
          if (key) saved = JSON.parse(localStorage.getItem(key));
        } catch {}
        setSessions(data.sessions);
        setLayout(restoreLayout(saved, data.sessions));
        setReady(true);
      })
      .catch((err) => {
        if (active) setError(errorText(err, "Could not load sessions."));
      });
    return () => {
      active = false;
    };
  }, [key, retry]);
  useEffect(() => {
    try {
      if (ready && key) localStorage.setItem(key, JSON.stringify(layout));
    } catch {}
  }, [ready, key, layout]);
  const group = layout.groups.find((g) => g.id === layout.active);
  useEffect(() => {
    tabstrip.current
      ?.querySelector('[aria-selected="true"]')
      ?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [layout.active, layout.groups.length]);
  const byId = new Map(sessions.map((s) => [s.id, s]));
  function title(id) {
    const s = byId.get(id);
    return (
      hosts.find((h) => h.id === s?.hostId)?.name ||
      s?.name ||
      s?.machineName ||
      s?.username ||
      "SSH terminal"
    );
  }
  function groupTitle(g) {
    if (g.title) return g.title;
    return g.ids.length === 1
      ? title(g.ids[0])
      : `${title(g.ids[0])} +${g.ids.length - 1}`;
  }
  function startRename(g) {
    setRename({ id: g.id, value: groupTitle(g), workspace: g.ids.length > 1 });
  }
  function saveRename(event) {
    event.preventDefault();
    const name = rename.value.trim().slice(0, 120);
    if (!name) return;
    setLayout((old) => ({
      ...old,
      groups: old.groups.map((g) => {
        if (g.id !== rename.id) return g;
        return {
          ...g,
          title: name,
          sessionTitles:
            g.ids.length === 1
              ? { ...g.sessionTitles, [g.ids[0]]: name }
              : g.sessionTitles,
        };
      }),
    }));
    setRename(null);
  }
  function patchGroup(fn) {
    setLayout((old) => ({
      ...old,
      groups: old.groups.map((g) => (g.id === old.active ? fn(g) : g)),
    }));
  }
  async function connect(
    target,
    requestId = pendingRequests.current.get(target.id) || newRequestId(),
    trust,
  ) {
    if (connecting || !ready) return;
    setError("");
    setConnecting(true);
    pendingRequests.current.set(target.id, requestId);
    setChallenge(null);
    try {
      const payload = {
        hostId: target.id,
        cols: 90,
        rows: 24,
        requestId,
        ...(trust
          ? {
              trustedFingerprint: trust.fingerprint,
              trustedHostId: trust.hostId,
              trustedHopIndex: trust.hopIndex ?? null,
            }
          : {}),
      };
      const { data } = await axios.post(base, payload);
      pendingRequests.current.delete(target.id);
      setSessions((old) =>
        old.some((s) => s.id === data.id) ? old : [...old, data],
      );
      setLayout((old) => ({
        groups: old.groups.some((g) => g.ids.includes(data.id))
          ? old.groups
          : [
              ...old.groups,
              { id: data.id, ids: [data.id], focus: data.id, split: false },
            ],
        active: old.groups.find((g) => g.ids.includes(data.id))?.id || data.id,
      }));
      setSidebar(false);
    } catch (err) {
      const detail = err.response?.data?.detail;
      if (err.response) pendingRequests.current.delete(target.id);
      if (detail?.code === "host_key_confirmation_required")
        setChallenge({ ...detail, target, requestId });
      else if (
        typeof detail === "string" &&
        /save ssh credentials/i.test(detail)
      )
        setSettings(target);
      else
        setError(
          errorText(
            err,
            "Could not open the terminal. Check SSH credentials and machine connectivity.",
          ),
        );
    } finally {
      setConnecting(false);
    }
  }
  async function closeSession() {
    const id = ending;
    setEnding(null);
    try {
      await axios.delete(base + "/" + encodeURIComponent(id));
    } catch (err) {
      if (err.response?.status !== 404) {
        setError(errorText(err, "Could not close the session."));
        return;
      }
    }
    setSessions((old) => old.filter((s) => s.id !== id));
    setLayout((old) => {
      const remaining = old.groups
        .flatMap((g) => g.ids)
        .filter((value) => value !== id);
      return restoreLayout(
        old,
        remaining.map((id) => ({ id })),
      );
    });
  }
  function dropType(event) {
    const r = event.currentTarget.getBoundingClientRect(),
      x = (event.clientX - r.x) / r.width;
    return x < 0.25 ? "before" : x > 0.75 ? "after" : "merge";
  }
  function changeWidths(first, second, a, b, diff) {
    const delta = Math.max(0.25 - a, Math.min(b - 0.25, diff));
    patchGroup((g) => ({
      ...g,
      weights: { ...g.weights, [first]: a + delta, [second]: b - delta },
    }));
  }
  function startResize(e, first, second) {
    const total = group.ids.reduce(
      (v, id) => v + (group.weights?.[id] || 1),
      0,
    );
    resize.current = {
      first,
      second,
      a: group.weights?.[first] || 1,
      b: group.weights?.[second] || 1,
      start: e.clientX,
      scale: total / Math.max(1, area.current.scrollWidth),
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  }
  return (
    <section
      aria-label="Terminals"
      className="relative flex h-full min-h-0 min-w-0 overflow-hidden"
    >
      {sidebar && (
        <button
          className="absolute inset-0 z-10 bg-black/40 md:hidden"
          aria-label="Close host list"
          onClick={() => setSidebar(false)}
        />
      )}
      <aside
        className={`${sidebar ? "flex" : "hidden"} absolute inset-y-0 left-0 z-20 w-64 shrink-0 flex-col gap-3 border-r border-border bg-background p-3 md:static md:flex md:w-52 lg:w-60`}
      >
        <div className="flex items-center justify-between gap-2">
          <h1 className="text-lg font-semibold">Terminals</h1>
          <Button
            size="sm"
            variant="outline"
            disabled={!ready}
            onClick={() => setSettings({})}
          >
            <IconPlus size={15} /> Add host
          </Button>
        </div>
        <label className="flex items-center gap-2 rounded-lg bg-control px-2.5 text-muted-foreground">
          <IconSearch size={15} />
          <input
            type="search"
            aria-label="Search hosts"
            placeholder="Search hosts"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="h-10 min-w-0 flex-1 bg-transparent text-sm text-foreground"
          />
        </label>
        <ul className="min-h-0 flex-1 overflow-y-auto">
          {filteredHosts.map((host) => (
            <li key={host.id} className="flex items-center">
              <button
                type="button"
                aria-label={`Connect to ${host.name}`}
                disabled={connecting || !ready}
                onClick={() => connect(host)}
                className="flex min-w-0 flex-1 items-center gap-2 rounded px-2 py-2 text-left hover:bg-accent"
              >
                <IconTerminal2 size={15} />
                <span className="min-w-0">
                  <span className="block truncate text-sm font-medium">
                    {host.name}
                  </span>
                  <span className="block truncate text-xs text-muted-foreground">
                    {host.username}@{host.host}
                  </span>
                </span>
              </button>
              <IconButton
                label={`Edit ${host.name}`}
                onClick={() => setSettings(host)}
              >
                <IconSettings size={15} />
              </IconButton>
            </li>
          ))}
        </ul>
        {!!query && !filteredHosts.length && (
          <p className="text-xs text-muted-foreground">No matching hosts.</p>
        )}
      </aside>
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <div className="flex min-h-11 items-center gap-1 border-b border-border px-2">
          <IconButton
            label="Show hosts"
            className="md:hidden"
            onClick={() => setSidebar(true)}
          >
            <IconPlus size={18} />
          </IconButton>
          <div
            ref={tabstrip}
            role="tablist"
            aria-label="Terminal workspaces"
            className="flex min-w-0 flex-1 gap-1 overflow-x-auto"
          >
            {layout.groups.map((g) => (
              <button
                key={g.id}
                role="tab"
                aria-selected={g === group}
                draggable
                onDoubleClick={() => startRename(g)}
                aria-keyshortcuts="F2"
                onKeyDown={(e) => {
                  if (e.key === "F2") {
                    e.preventDefault();
                    startRename(g);
                    return;
                  }
                  if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
                  const delta = e.key === "ArrowLeft" ? -1 : 1,
                    neighbor = layout.groups[layout.groups.indexOf(g) + delta];
                  if (!neighbor) return;
                  e.preventDefault();
                  if (e.altKey)
                    setLayout((old) =>
                      moveGroup(
                        old,
                        g.id,
                        neighbor.id,
                        delta < 0 ? "before" : "after",
                      ),
                    );
                  else {
                    setLayout((old) => ({ ...old, active: neighbor.id }));
                    e.currentTarget.parentElement.children[
                      layout.groups.indexOf(neighbor)
                    ]?.focus();
                  }
                }}
                title="Double-click or press F2 to rename. Alt + Left or Right moves this tab."
                onDragStart={(e) => {
                  e.dataTransfer.setData("application/x-porthub-tab", g.id);
                  e.dataTransfer.effectAllowed = "move";
                }}
                onDragEnd={() => setDrop(null)}
                onDragOver={(e) => {
                  if (
                    e.dataTransfer.types.includes("application/x-porthub-tab")
                  ) {
                    e.preventDefault();
                    setDrop({ id: g.id, type: dropType(e) });
                  }
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  const source = e.dataTransfer.getData(
                    "application/x-porthub-tab",
                  );
                  const position = dropType(e);
                  setLayout((old) => moveGroup(old, source, g.id, position));
                  setDrop(null);
                }}
                onClick={() => setLayout((old) => ({ ...old, active: g.id }))}
                className={`max-w-56 shrink-0 truncate rounded-t-md border-b-2 px-3 py-2 text-sm ${g === group ? "border-primary bg-control font-medium" : "border-transparent text-muted-foreground"} ${drop?.id !== g.id ? "" : drop.type === "merge" ? "ring-1 ring-inset ring-primary" : drop.type === "before" ? "shadow-[inset_3px_0_hsl(var(--primary))]" : "shadow-[inset_-3px_0_hsl(var(--primary))]"}`}
              >
                {groupTitle(g)}
              </button>
            ))}
          </div>
          {group && (
            <IconButton
              label={group.ids.length > 1 ? "Rename workspace" : "Rename tab"}
              onClick={() => startRename(group)}
            >
              <IconPencil size={16} />
            </IconButton>
          )}
        </div>
        {error && (
          <div
            role="alert"
            className="flex items-center gap-2 px-3 py-2 text-sm text-destructive"
          >
            {error}
            {!ready && (
              <Button size="sm" onClick={() => setRetry((n) => n + 1)}>
                Retry
              </Button>
            )}
          </div>
        )}
        {!group ? (
          <div className="m-auto space-y-2 px-4 text-center">
            <IconTerminal2
              size={30}
              className="mx-auto text-muted-foreground"
            />
            <h2 className="font-semibold">
              {ready ? "Open a terminal" : "Loading sessions…"}
            </h2>
            {ready && (
              <p className="text-sm text-muted-foreground">
                Choose a saved host to connect over SSH.
              </p>
            )}
          </div>
        ) : (
          <>
            {(layout.groups.length > 1 || group.ids.length > 1) && (
              <div className="flex flex-wrap items-center gap-2 border-b border-border px-2 py-1">
                {layout.groups.length > 1 && (
                  <SearchDropdown
                    aria-label="Group with workspace"
                    value=""
                    onChange={(e) =>
                      setLayout((old) =>
                        moveGroup(old, group.id, e.target.value, "merge"),
                      )
                    }
                  >
                    <option value="">Group with…</option>
                    {layout.groups
                      .filter((g) => g !== group)
                      .map((g) => (
                        <option key={g.id} value={g.id}>
                          {groupTitle(g)}
                        </option>
                      ))}
                  </SearchDropdown>
                )}
                {group.ids.length > 1 && (
                  <>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() =>
                        patchGroup((g) => ({ ...g, split: !g.split }))
                      }
                    >
                      {group.split ? (
                        <IconFocus2 size={15} />
                      ) : (
                        <IconColumns2 size={15} />
                      )}{" "}
                      {group.split ? "Focus view" : "Split view"}
                    </Button>
                    {!group.split && (
                      <SearchDropdown
                        aria-label="Focused session"
                        value={group.focus}
                        onChange={(e) =>
                          patchGroup((g) => ({ ...g, focus: e.target.value }))
                        }
                      >
                        {group.ids.map((id) => (
                          <option key={id} value={id}>
                            {title(id)}
                          </option>
                        ))}
                      </SearchDropdown>
                    )}
                  </>
                )}
              </div>
            )}
            <div
              ref={area}
              className="flex min-h-0 min-w-0 flex-1 overflow-x-auto bg-[#101318]"
            >
              {group.ids
                .filter((id) => group.split || id === group.focus)
                .map((id, index) => (
                  <Fragment key={id}>
                    {index > 0 && (
                      <div
                        role="separator"
                        aria-orientation="vertical"
                        aria-label={`Resize ${title(id)}`}
                        tabIndex={0}
                        className="w-2 shrink-0 cursor-col-resize touch-none bg-border hover:bg-primary focus-visible:bg-primary"
                        onPointerDown={(e) =>
                          startResize(e, group.ids[index - 1], id)
                        }
                        onPointerMove={(e) => {
                          const r = resize.current;
                          if (
                            r &&
                            e.currentTarget.hasPointerCapture(e.pointerId)
                          )
                            changeWidths(
                              r.first,
                              r.second,
                              r.a,
                              r.b,
                              (e.clientX - r.start) * r.scale,
                            );
                        }}
                        onLostPointerCapture={() => {
                          resize.current = null;
                        }}
                        onKeyDown={(e) => {
                          if (!["ArrowLeft", "ArrowRight"].includes(e.key))
                            return;
                          e.preventDefault();
                          const first = group.ids[index - 1];
                          changeWidths(
                            first,
                            id,
                            group.weights?.[first] || 1,
                            group.weights?.[id] || 1,
                            e.key === "ArrowRight" ? 0.1 : -0.1,
                          );
                        }}
                      />
                    )}
                    <section
                      aria-label={title(id) + " terminal"}
                      className="flex min-h-0 min-w-[12rem] flex-col"
                      style={{ flex: `${group.weights?.[id] || 1} 1 0%` }}
                    >
                      <div className="flex h-9 items-center gap-1 bg-zinc-900 px-2 text-xs text-zinc-200">
                        <IconTerminal2 size={14} />
                        <span className="min-w-0 flex-1 truncate">
                          {title(id)}
                        </span>
                        {group.ids.length > 1 && (
                          <IconButton
                            label={`Move ${title(id)} to separate tab`}
                            onClick={() => setLayout((old) => detach(old, id))}
                          >
                            <IconArrowBarToRight size={15} />
                          </IconButton>
                        )}
                        <IconButton
                          label={`Close ${title(id)} session`}
                          onClick={() => setEnding(id)}
                        >
                          <IconX size={15} />
                        </IconButton>
                      </div>
                      <SessionPane id={id} />
                    </section>
                  </Fragment>
                ))}
            </div>
          </>
        )}
      </div>
      {settings && (
        <Dialog
          opened
          closeButtonProps={{ "aria-label": "Close SSH settings" }}
          title={settings.id ? "Edit SSH host" : "Add SSH host"}
          onClose={() => setSettings(null)}
        >
          <SshHostEditor
            profile={settings}
            hosts={hosts}
            machines={machines}
            onSaved={(host) => {
              setHosts((old) => [...old.filter((h) => h.id !== host.id), host]);
              setSettings(null);
            }}
            onRemoved={(id) => {
              setHosts((old) => old.filter((h) => h.id !== id));
              setSettings(null);
            }}
          />
        </Dialog>
      )}
      {rename && (
        <Dialog
          opened
          title={rename.workspace ? "Rename workspace" : "Rename tab"}
          onClose={() => setRename(null)}
        >
          <form className="space-y-4" onSubmit={saveRename}>
            <label className="block text-sm font-medium">
              Title
              <input
                data-autofocus
                maxLength={120}
                value={rename.value}
                onFocus={(event) => event.target.select()}
                onChange={(event) =>
                  setRename({ ...rename, value: event.target.value })
                }
                className="mt-1 block w-full rounded-md border border-input bg-control px-3 py-2 text-base sm:text-sm"
              />
            </label>
            <div className="flex gap-2">
              <Button type="submit" disabled={!rename.value.trim()}>
                Save title
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={() => setRename(null)}
              >
                Cancel
              </Button>
            </div>
          </form>
        </Dialog>
      )}
      {challenge && (
        <Dialog
          opened
          title="Verify SSH host key"
          onClose={() => setChallenge(null)}
        >
          <p className="mb-2 text-sm">
            Verify this fingerprint with the administrator of{" "}
            {challenge.host || challenge.target?.host} before connecting.
          </p>
          {challenge.previousFingerprint && (
            <p className="text-sm text-destructive">
              The previously trusted host key has changed.
            </p>
          )}
          <p className="break-all rounded bg-control p-3 font-mono text-xs">
            {challenge.algorithm} {challenge.fingerprint}
          </p>
          <div className="mt-4 flex gap-2">
            <Button
              onClick={() =>
                connect(challenge.target, challenge.requestId, challenge)
              }
            >
              Trust and connect
            </Button>
            <Button variant="ghost" onClick={() => setChallenge(null)}>
              Cancel
            </Button>
          </div>
        </Dialog>
      )}
      {ending && (
        <Dialog
          opened
          title="Close terminal session?"
          onClose={() => setEnding(null)}
        >
          <p className="text-sm">This ends the shell on {title(ending)}.</p>
          <div className="mt-4 flex gap-2">
            <Button onClick={closeSession}>End session</Button>
            <Button variant="ghost" onClick={() => setEnding(null)}>
              Keep open
            </Button>
          </div>
        </Dialog>
      )}
    </section>
  );
}
