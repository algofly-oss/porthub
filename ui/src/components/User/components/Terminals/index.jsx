import { Fragment, useEffect, useRef, useState } from "react";
import axios from "axios";
import {
  IconAlertCircle,
  IconArrowBarToRight,
  IconArrowUpRight,
  IconColumns2,
  IconFocus2,
  IconGripVertical,
  IconLoader2,
  IconPlus,
  IconPencil,
  IconSearch,
  IconServer,
  IconSettings,
  IconTerminal2,
  IconX,
} from "@tabler/icons-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";

import SshHostEditor, { errorText } from "./SshHostEditor";
import SessionPane from "./SessionPane";
import { restoreLayout, moveGroup, detach, removeSession } from "./layout.mjs";

const base = "/api/ssh-sessions";
const empty = { groups: [], active: "catalog" };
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
function HostSearch({ name, value, onChange, autoFocus = false }) {
  return (
    <label className="search-field flex max-w-md items-center gap-2 rounded-lg border border-transparent bg-control px-2.5 text-muted-foreground">
      <IconSearch size={16} />
      <input
        type="search"
        aria-label={name}
        placeholder={name}
        autoFocus={autoFocus}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-10 min-w-0 flex-1 !appearance-none !rounded-none !border-0 !bg-transparent !p-0 text-base text-foreground !shadow-none !outline-none !ring-0 md:text-sm"
      />
    </label>
  );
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
  const [query, setQuery] = useState("");
  const [choosing, setChoosing] = useState(false);
  const [machineQuery, setMachineQuery] = useState("");
  const [hosts, setHosts] = useState([]),
    [machines, setMachines] = useState([]);
  const search = query.trim().toLowerCase();
  const matches = (values) =>
    values.some((value) =>
      String(value ?? "")
        .toLowerCase()
        .includes(search),
    );
  const machineById = new Map(machines.map((machine) => [machine.id, machine]));
  function machineFields(machine) {
    return machine
      ? [
          machine.name,
          ...(machine.privateAddresses || []),
          ...(machine.publicAddresses || []),
        ]
      : [];
  }
  const filteredHosts = hosts.filter((host) =>
    matches([
      host.name,
      host.host,
      host.username,
      host.port,
      ...machineFields(machineById.get(host.machineId)),
    ]),
  );
  const filteredMachines = machines.filter((machine) =>
    machineFields(machine).some((v) =>
      String(v || "")
        .toLowerCase()
        .includes(machineQuery.trim().toLowerCase()),
    ),
  );
  function openChooser() {
    setMachineQuery("");
    setChoosing(true);
  }
  function chooseHost(profile) {
    setChoosing(false);
    setSettings(profile);
  }
  function suggestedHost(machine) {
    const privateAddresses = machine.privateAddresses || [];
    const host =
      privateAddresses.find(
        (address) => /[a-z]/i.test(address) && !address.includes(":"),
      ) || privateAddresses[0];
    return {
      name:
        machine.name?.trim() ||
        host ||
        machine.publicAddresses?.[0] ||
        machine.id,
      host: host || machine.publicAddresses?.[0] || "",
      machineId: host ? machine.id : null,
      port: 22,
    };
  }
  const [sessions, setSessions] = useState([]),
    [layout, setLayout] = useState(empty),
    [ready, setReady] = useState(false),
    [retry, setRetry] = useState(0);
  const [error, setError] = useState(""),
    [connectingHost, setConnectingHost] = useState(null);
  const [settings, setSettings] = useState(null),
    [challenge, setChallenge] = useState(null),
    [ending, setEnding] = useState(null);
  const [rename, setRename] = useState(null);
  const [drop, setDrop] = useState(null),
    pendingRequests = useRef(new Map()),
    tabstrip = useRef(null),
    draggedGroup = useRef(null),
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
    if (connectingHost || !ready) return;
    setError("");
    setConnectingHost(target.id);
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
      setConnectingHost(null);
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
    sessionEnded(id);
  }
  function sessionEnded(id) {
    setSessions((old) => old.filter((s) => s.id !== id));
    setLayout((old) => removeSession(old, id));
  }
  function paneTarget(element, x) {
    const bounds = element.getBoundingClientRect();
    return {
      type: "merge",
      id: group.id,
      paneId: element.dataset.sshPane,
      side: x < bounds.left + bounds.width / 2 ? "left" : "right",
    };
  }
  function dropType(target, clientX) {
    const r = target.getBoundingClientRect(),
      x = (clientX - r.x) / r.width;
    return x < 0.25 ? "before" : x > 0.75 ? "after" : "merge";
  }
  function touchDrag(id, pane = false) {
    function hit(event) {
      const element = document.elementFromPoint(event.clientX, event.clientY);
      if (pane)
        return element?.closest("[data-ssh-detach]")
          ? { type: "detach" }
          : null;
      const section = element?.closest("[data-ssh-pane]");
      if (section && group && group.id !== id)
        return paneTarget(section, event.clientX);
      const tab = element?.closest("[data-ssh-group]");
      return tab && tab.dataset.sshGroup !== id
        ? { id: tab.dataset.sshGroup, type: dropType(tab, event.clientX) }
        : null;
    }
    return {
      onPointerDown(event) {
        if (event.pointerType === "touch") {
          event.currentTarget.setPointerCapture(event.pointerId);
          event.stopPropagation();
        }
      },
      onPointerMove(event) {
        if (
          event.pointerType === "touch" &&
          event.currentTarget.hasPointerCapture(event.pointerId)
        )
          setDrop(hit(event));
      },
      onPointerUp(event) {
        if (
          event.pointerType !== "touch" ||
          !event.currentTarget.hasPointerCapture(event.pointerId)
        )
          return;
        event.preventDefault();
        event.stopPropagation();
        const target = hit(event);
        if (target)
          setLayout((old) =>
            pane
              ? detach(old, id)
              : moveGroup(
                  old,
                  id,
                  target.id,
                  target.type,
                  target.paneId,
                  target.side,
                ),
          );
        setDrop(null);
      },
      onPointerCancel() {
        setDrop(null);
      },
      onClick(event) {
        event.stopPropagation();
      },
    };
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
  const errorNotice = error && (
    <div
      role="alert"
      className="mb-3 flex max-w-2xl items-center gap-2 rounded-lg bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-950/40 dark:text-red-300"
    >
      <IconAlertCircle size={16} aria-hidden className="shrink-0" />
      <span className="min-w-0 flex-1 break-words">{error}</span>
      {!ready && (
        <Button
          size="sm"
          variant="ghost"
          onClick={() => setRetry((n) => n + 1)}
        >
          Retry
        </Button>
      )}
      <IconButton
        label="Dismiss error"
        className="h-8 w-8 shrink-0"
        onClick={() => setError("")}
      >
        <IconX size={15} />
      </IconButton>
    </div>
  );
  return (
    <section
      aria-label="Terminals"
      className="relative flex h-full min-h-0 min-w-0 overflow-hidden"
    >
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <div className="flex min-h-14 items-center gap-1 border-b border-border bg-surface px-2 sm:px-4">
          <div
            ref={tabstrip}
            role="tablist"
            aria-label="Terminal workspaces"
            className="flex min-w-0 items-center gap-1 overflow-x-auto py-1"
          >
            <button
              role="tab"
              aria-selected={!group}
              onClick={() =>
                setLayout((old) => ({ ...old, active: "catalog" }))
              }
              onKeyDown={(e) => {
                if (e.key === "ArrowRight" && layout.groups.length) {
                  e.preventDefault();
                  setLayout((old) => ({ ...old, active: old.groups[0].id }));
                  tabstrip.current
                    ?.querySelectorAll('[role="tab"]')[1]
                    ?.focus();
                }
              }}
              className={`sticky left-0 z-10 inline-flex h-11 shrink-0 items-center gap-2 rounded-lg border px-3 text-sm sm:h-9 ${!group ? "border-border bg-control font-medium text-foreground" : "border-transparent bg-surface text-muted-foreground hover:bg-control"}`}
            >
              <IconServer size={16} /> My machines
            </button>
            {layout.groups.map((g) => (
              <div
                key={g.id}
                className={`flex shrink-0 items-center rounded-lg border ${g === group ? "border-border bg-control" : "border-transparent hover:bg-control"}`}
              >
                <button
                  data-ssh-group={g.id}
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
                      neighbor =
                        layout.groups[layout.groups.indexOf(g) + delta];
                    if (!neighbor) {
                      if (delta === -1 && !e.altKey) {
                        e.preventDefault();
                        setLayout((old) => ({ ...old, active: "catalog" }));
                        tabstrip.current
                          ?.querySelector('[role="tab"]')
                          ?.focus();
                      }
                      return;
                    }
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
                      tabstrip.current
                        ?.querySelectorAll('[role="tab"]')
                        [layout.groups.indexOf(neighbor) + 1]?.focus();
                    }
                  }}
                  title={`${groupTitle(g)} · Double-click or press F2 to rename. Alt + Left or Right moves this tab.`}
                  onDragStart={(e) => {
                    draggedGroup.current = g.id;
                    e.dataTransfer.setData("application/x-porthub-tab", g.id);
                    e.dataTransfer.effectAllowed = "move";
                  }}
                  onDragEnd={() => {
                    draggedGroup.current = null;
                    setDrop(null);
                  }}
                  onDragOver={(e) => {
                    if (
                      e.dataTransfer.types.includes("application/x-porthub-tab")
                    ) {
                      e.preventDefault();
                      setDrop({
                        id: g.id,
                        type: dropType(e.currentTarget, e.clientX),
                      });
                    }
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    const source = e.dataTransfer.getData(
                      "application/x-porthub-tab",
                    );
                    const position = dropType(e.currentTarget, e.clientX);
                    setLayout((old) => moveGroup(old, source, g.id, position));
                    setDrop(null);
                  }}
                  onClick={() => setLayout((old) => ({ ...old, active: g.id }))}
                  className={`inline-flex h-11 min-w-0 max-w-[min(8rem,32vw)] items-center rounded-lg sm:max-w-48 px-2 text-sm sm:h-9 ${g === group ? "font-medium" : "text-muted-foreground"} ${drop?.id !== g.id ? "" : drop.type === "merge" ? "ring-1 ring-inset ring-primary" : drop.type === "before" ? "shadow-[inset_3px_0_hsl(var(--primary))]" : "shadow-[inset_-3px_0_hsl(var(--primary))]"}`}
                >
                  <span
                    {...touchDrag(g.id)}
                    aria-hidden="true"
                    className="-my-2 -ml-2 mr-1 inline-flex h-11 w-8 shrink-0 touch-none items-center justify-center align-middle md:hidden"
                  >
                    <IconGripVertical size={17} />
                  </span>
                  <IconTerminal2
                    size={15}
                    className="mr-1.5 hidden shrink-0 align-middle text-muted-foreground md:inline-block"
                  />
                  <span className="min-w-0 truncate">{groupTitle(g)}</span>
                </button>
                {g.ids.length === 1 && (
                  <button
                    type="button"
                    aria-label={`Close ${title(g.ids[0])} session`}
                    onClick={() => setEnding(g.ids[0])}
                    className="mr-1 inline-flex h-11 w-7 shrink-0 sm:h-8 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground"
                  >
                    <IconX size={14} />
                  </button>
                )}
              </div>
            ))}
          </div>
          {group?.ids.length > 1 && (
            <button
              type="button"
              data-ssh-detach
              aria-label="New tab from pane"
              title="Drop a pane here to open it in its own tab"
              onClick={() => setLayout((old) => detach(old, group.focus))}
              onDragOver={(e) => {
                if (
                  e.dataTransfer.types.includes("application/x-porthub-pane")
                ) {
                  e.preventDefault();
                  setDrop({ type: "detach" });
                }
              }}
              onDragLeave={() => setDrop(null)}
              onDrop={(e) => {
                const id = e.dataTransfer.getData("application/x-porthub-pane");
                if (id) {
                  e.preventDefault();
                  setLayout((old) => detach(old, id));
                }
                setDrop(null);
              }}
              className={`shrink-0 rounded-md border border-dashed p-2 text-muted-foreground ${drop?.type === "detach" ? "border-primary bg-accent" : "border-border"}`}
            >
              <IconArrowBarToRight size={17} />
            </button>
          )}
          {group && (
            <Button
              size="sm"
              variant="ghost"
              aria-label="Add host"
              className="h-11 min-w-11 shrink-0 px-2 sm:h-9"
              disabled={!ready}
              onClick={openChooser}
            >
              <IconPlus size={18} />
              <span className="hidden sm:inline">Add host</span>
            </Button>
          )}
          {group?.ids.length > 1 && (
            <>
              <IconButton
                label={group.split ? "Focus view" : "Split view"}
                onClick={() => patchGroup((g) => ({ ...g, split: !g.split }))}
              >
                {group.split ? (
                  <IconFocus2 size={16} />
                ) : (
                  <IconColumns2 size={16} />
                )}
              </IconButton>
              {!group.split && (
                <IconButton
                  label="Next session"
                  onClick={() =>
                    patchGroup((g) => ({
                      ...g,
                      focus: g.ids[(g.ids.indexOf(g.focus) + 1) % g.ids.length],
                    }))
                  }
                >
                  <IconTerminal2 size={16} />
                </IconButton>
              )}
            </>
          )}
          {group && (
            <IconButton
              label={group.ids.length > 1 ? "Rename workspace" : "Rename tab"}
              onClick={() => startRename(group)}
            >
              <IconPencil size={16} />
            </IconButton>
          )}
        </div>
        {group && error && errorNotice}
        {!group ? (
          <div
            role="tabpanel"
            aria-label="My machines"
            className="min-h-0 flex-1 overflow-y-auto"
          >
            <header className="flex min-h-14 items-center gap-3 border-b border-border bg-surface/50 px-3 py-2 sm:px-5">
              <Button
                aria-label="Add host"
                size="sm"
                variant="outline"
                className="h-10 shrink-0 gap-1.5 rounded-lg bg-control px-3 sm:h-9"
                disabled={!ready}
                onClick={openChooser}
              >
                <IconPlus size={16} /> New host
              </Button>
              {!!hosts.length && (
                <div className="min-w-0 max-w-64 flex-1">
                  <HostSearch
                    name="Search hosts"
                    value={query}
                    onChange={setQuery}
                  />
                </div>
              )}
            </header>
            <div className="px-3 pb-6 pt-4 sm:px-5">
              {errorNotice}
              {ready && hosts.length > 0 && (
                <h1 className="mb-2.5 flex items-baseline gap-2 text-sm font-semibold">
                  Hosts{" "}
                  <span className="text-xs font-normal tabular-nums text-muted-foreground">
                    {hosts.length}
                  </span>
                </h1>
              )}
              {filteredHosts.length ? (
                <ul className="grid gap-2 [grid-template-columns:repeat(auto-fill,minmax(min(100%,17rem),1fr))]">
                  {filteredHosts.map((host) => (
                    <li
                      key={host.id}
                      className="group flex min-h-[4.5rem] min-w-0 items-center rounded-xl border border-transparent bg-control pr-1.5 transition-colors hover:bg-accent"
                    >
                      <button
                        type="button"
                        aria-label={`Connect to ${host.name}`}
                        disabled={!ready || Boolean(connectingHost)}
                        aria-busy={connectingHost === host.id}
                        onClick={() => connect(host)}
                        className="flex min-w-0 flex-1 items-center gap-3 rounded-l-xl bg-transparent px-3 py-3 text-left"
                      >
                        <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-primary text-primary-foreground">
                          {connectingHost === host.id ? (
                            <IconLoader2
                              aria-hidden
                              size={19}
                              className="shrink-0 motion-safe:animate-spin"
                            />
                          ) : (
                            <IconTerminal2 size={19} className="shrink-0" />
                          )}
                        </span>
                        <span className="min-w-0">
                          <span className="block truncate text-sm font-semibold leading-5">
                            {host.name}
                          </span>
                          <span className="block truncate text-xs leading-5 text-muted-foreground">
                            {connectingHost === host.id ? (
                              "Connecting…"
                            ) : (
                              <>
                                {host.username}@{host.host}
                                {host.port && Number(host.port) !== 22
                                  ? `:${host.port}`
                                  : ""}
                              </>
                            )}
                          </span>
                        </span>
                        <IconArrowUpRight
                          size={15}
                          aria-hidden
                          className="ml-auto shrink-0 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100"
                        />
                      </button>
                      <IconButton
                        className="h-11 w-11 shrink-0 text-muted-foreground hover:bg-transparent hover:text-foreground sm:h-8 sm:w-8 [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 [@media(hover:hover)]:group-focus-within:opacity-100"
                        label={`Edit ${host.name}`}
                        onClick={() => setSettings(host)}
                      >
                        <IconSettings size={16} />
                      </IconButton>
                    </li>
                  ))}
                </ul>
              ) : ready && !error && !hosts.length ? (
                <div className="mx-auto flex max-w-sm flex-col items-center px-3 py-10 text-center sm:py-16">
                  <span className="mb-4 inline-flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-surface text-foreground">
                    <IconTerminal2 size={24} stroke={1.6} />
                  </span>
                  <h1 className="text-xl font-semibold tracking-tight">
                    Connect your first host
                  </h1>
                  <p className="mb-5 mt-2 max-w-xs text-sm leading-6 text-muted-foreground">
                    Choose a registered machine or enter an SSH address to open
                    a terminal.
                  </p>
                  <Button onClick={openChooser}>
                    <IconPlus size={16} /> Add SSH host
                  </Button>
                </div>
              ) : (
                <p role="status" className="py-4 text-sm text-muted-foreground">
                  {!ready
                    ? error
                      ? "Host list unavailable."
                      : "Loading hosts…"
                    : "No matching saved hosts."}
                </p>
              )}
            </div>
          </div>
        ) : (
          <>
            <div
              ref={area}
              className={`flex min-h-0 min-w-0 flex-1 overflow-x-auto bg-black ${group.split && group.ids.length > 1 ? "p-1.5" : ""}`}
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
                        className="w-1.5 shrink-0 cursor-col-resize touch-none bg-black hover:bg-zinc-700"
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
                      data-ssh-pane={id}
                      onPointerDown={() => {
                        if (group.focus !== id)
                          patchGroup((g) => ({ ...g, focus: id }));
                      }}
                      onDragOver={(event) => {
                        if (
                          draggedGroup.current === group.id ||
                          !event.dataTransfer.types.includes(
                            "application/x-porthub-tab",
                          )
                        )
                          return;
                        event.preventDefault();
                        setDrop(paneTarget(event.currentTarget, event.clientX));
                      }}
                      onDragLeave={(event) => {
                        if (!event.currentTarget.contains(event.relatedTarget))
                          setDrop(null);
                      }}
                      onDrop={(event) => {
                        const source = event.dataTransfer.getData(
                          "application/x-porthub-tab",
                        );
                        if (!source) return;
                        event.preventDefault();
                        const target = paneTarget(
                          event.currentTarget,
                          event.clientX,
                        );
                        setLayout((old) =>
                          moveGroup(
                            old,
                            source,
                            group.id,
                            "merge",
                            id,
                            target.side,
                          ),
                        );
                        setDrop(null);
                      }}
                      className={`relative flex min-h-0 min-w-[12rem] flex-col overflow-hidden bg-black ${group.split && group.ids.length > 1 ? "rounded-lg border border-zinc-800" : ""}`}
                      style={{ flex: `${group.weights?.[id] || 1} 1 0%` }}
                    >
                      {group.ids.length > 1 && (
                        <div className="flex h-7 shrink-0 items-center gap-1 px-2 text-xs text-zinc-300">
                          <span
                            draggable
                            aria-label={`Drag ${title(id)} pane`}
                            title="Drag this pane to a new tab"
                            {...touchDrag(id, true)}
                            onDragStart={(e) => {
                              e.dataTransfer.setData(
                                "application/x-porthub-pane",
                                id,
                              );
                              e.dataTransfer.effectAllowed = "move";
                            }}
                            onDragEnd={() => setDrop(null)}
                            className="flex h-11 w-8 shrink-0 cursor-grab sm:h-8 touch-none items-center justify-center"
                          >
                            <IconGripVertical size={16} />
                          </span>
                          <span className="min-w-0 flex-1 truncate">
                            {title(id)}{" "}
                            <small className="text-zinc-500">
                              ssh {byId.get(id)?.username}
                            </small>
                          </span>
                          {group.ids.length > 1 && (
                            <IconButton
                              label={`Move ${title(id)} to separate tab`}
                              onClick={() =>
                                setLayout((old) => detach(old, id))
                              }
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
                      )}
                      <SessionPane
                        id={id}
                        autoFocus={id === group.focus}
                        onEnd={sessionEnded}
                      />
                      {drop?.paneId === id && (
                        <div
                          aria-hidden
                          data-drop-side={drop.side}
                          className={`pointer-events-none absolute inset-y-0 z-10 w-1/2 rounded-md bg-emerald-500/30 ${drop.side === "right" ? "right-0" : "left-0"}`}
                        />
                      )}
                    </section>
                  </Fragment>
                ))}
            </div>
          </>
        )}
      </div>
      {choosing && (
        <Dialog
          opened
          title="Add host"
          onClose={() => setChoosing(false)}
          closeButtonProps={{ "aria-label": "Close host picker" }}
        >
          <HostSearch
            name="Search registered machines"
            value={machineQuery}
            onChange={setMachineQuery}
            autoFocus
          />
          <h2 className="mb-1 mt-4 text-xs font-medium text-muted-foreground">
            Registered machines
          </h2>
          <ul className="max-h-64 overflow-y-auto">
            {filteredMachines.map((machine) => {
              const profile = suggestedHost(machine);
              return (
                <li key={machine.id}>
                  <button
                    type="button"
                    aria-label={`Set up SSH for ${profile.name}`}
                    onClick={() => chooseHost(profile)}
                    className="flex w-full min-w-0 items-center gap-3 rounded-md px-2 py-2 text-left hover:bg-accent"
                  >
                    <IconServer
                      size={16}
                      className="shrink-0 text-muted-foreground"
                    />
                    <span className="min-w-0">
                      <span className="block truncate text-sm font-medium">
                        {profile.name}
                      </span>
                      <span className="block truncate text-xs text-muted-foreground">
                        {profile.host || "Configure address"}
                      </span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
          {!filteredMachines.length && (
            <p role="status" className="py-2 text-sm text-muted-foreground">
              {machineQuery
                ? "No matching registered machines."
                : "No registered machines."}
            </p>
          )}
          <div className="mt-3 border-t border-border pt-3">
            <Button variant="outline" size="sm" onClick={() => chooseHost({})}>
              <IconPlus size={15} /> Use a custom address
            </Button>
          </div>
        </Dialog>
      )}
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
