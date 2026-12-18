import { useEffect, useState } from "react";
import axios from "axios";
import {
  IconPlus,
  IconSearch,
  IconChevronRight,
  IconChevronDown,
  IconDots,
  IconFolderPlus,
  IconFolderSymlink,
  IconFolders,
  IconTerminal2,
  IconServer,
  IconSettings,
  IconLoader2,
} from "@tabler/icons-react";
import { Tooltip } from "@/components/ui/tooltip";
import { Menu } from "@/components/ui/menu";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import MachineOsIcon from "@/components/ui/machine-os-icon";
import { errorText } from "./SshHostEditor";
const grid =
  "grid gap-2 [grid-template-columns:repeat(auto-fill,minmax(min(100%,16rem),1fr))]";
const tile =
  "group flex min-h-[4.25rem] min-w-0 items-center rounded-xl bg-surface pr-1.5 shadow-sm transition-colors hover:bg-accent";
const action =
  "inline-flex h-10 w-8 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:text-foreground [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 [@media(hover:hover)]:group-focus-within:opacity-100";
const dragType = "application/x-porthub-ssh-host";
function HostBadge({ machine, busy }) {
  const metadata = [machine?.os, machine?.platform, machine?.distro]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  const distro = String(machine?.distro || "")
    .toLowerCase()
    .split(/[ /]/)[0];
  const os = /windows/.test(metadata)
    ? "windows"
    : /darwin|macos|mac os/.test(metadata)
      ? "macos"
      : /linux|ubuntu|debian|fedora|arch|alpine|rhel/.test(metadata)
        ? "linux"
        : null;
  const badgeColors = {
    ubuntu: "bg-[#e35f30]",
    debian: "bg-[#b91850]",
    rhel: "bg-[#c83c32]",
    redhat: "bg-[#c83c32]",
  };
  const color =
    badgeColors[distro] ||
    (os === "windows"
      ? "bg-[#1976c9]"
      : os === "macos"
        ? "bg-[#57606c]"
        : "bg-control text-muted-foreground");
  return (
    <span
      className={`inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${badgeColors[distro] || os === "windows" || os === "macos" ? "text-white" : ""} ${color}`}
      title={machine?.distro || os || "SSH host"}
    >
      {busy ? (
        <IconLoader2 size={19} className="animate-spin" />
      ) : os ? (
        <MachineOsIcon os={os} distribution={distro} size={20} />
      ) : (
        <IconServer size={19} />
      )}
    </span>
  );
}
function useAgentStatus(ids) {
  const [status, setStatus] = useState({});
  useEffect(() => {
    if (!ids) return;
    const ctl = new AbortController();
    let busy = false;
    async function refresh() {
      if (busy || document.hidden || !ids) return;
      busy = true;
      const next = {};
      const keys = ids.split(",");
      try {
        for (let i = 0; i < keys.length; i += 100) {
          const { data } = await axios.get("/api/inventory/status", {
            signal: ctl.signal,
            params: { ids: keys.slice(i, i + 100).join(",") },
          });
          for (const row of data.data || []) next[row._id] = row;
        }
        if (!ctl.signal.aborted) setStatus(next);
      } catch {
        if (!ctl.signal.aborted) setStatus({});
      } finally {
        busy = false;
      }
    }
    refresh();
    const timer = setInterval(refresh, 60000);
    document.addEventListener("visibilitychange", refresh);
    window.addEventListener("online", refresh);
    return () => {
      ctl.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
      window.removeEventListener("online", refresh);
    };
  }, [ids]);
  return status;
}
function AgentStatus({ row }) {
  if (!row) return null;
  if (
    row.connection_status === "online" ||
    (!row.connection_status && row.is_active === true)
  )
    return (
      <span
        role="img"
        aria-label="Agent online"
        title="Agent online"
        className="h-2 w-2 shrink-0 rounded-full bg-emerald-500"
      />
    );
  if (row.connection_status === "auth_required" || row.auth_required)
    return (
      <small className="truncate text-[10px] text-muted-foreground">
        Sign-in required
      </small>
    );
  if (row.connection_status !== "offline" && row.is_active !== false)
    return null;
  const raw = row.last_seen_at;
  const time = raw
    ? new Date(
        typeof raw === "string" && !/(Z|[+-]\d\d:\d\d)$/i.test(raw)
          ? raw + "Z"
          : raw,
      ).getTime()
    : NaN;
  let label = "Offline";
  if (Number.isFinite(time)) {
    const mins = Math.max(0, Math.floor((Date.now() - time) / 60000));
    label =
      mins < 1
        ? "Last seen just now"
        : `Last seen ${mins < 60 ? mins + "m" : mins < 1440 ? Math.floor(mins / 60) + "h" : Math.floor(mins / 1440) + "d"} ago`;
  }
  const description = Number.isFinite(time) ? `Offline · ${label}` : "Offline";
  return (
    <Tooltip label={description} events={{ hover: true, focus: true, touch: false }}>
      <span role="img" aria-label={description} className="h-2 w-2 shrink-0 rounded-full bg-red-500" />
    </Tooltip>
  );
}
export default function HostCatalog({
  active,
  hosts,
  recent,
  setHosts,
  machines,
  setMachines,
  machineGroups,
  setupMachine,
  folders,
  setFolders,
  folderId,
  setFolderId,
  filteredHosts,
  ready,
  connectingHost,
  pendingLabel,
  cancelConnection,
  connect,
  edit,
  openChooser,
  openSettings,
  query,
  setQuery,
  error,
  reportError,
  errorNotice,
}) {
  const agentIds = active
    ? [...machines.values()]
        .filter((machine) => machine.kind !== "virtual_host")
        .map((machine) => machine.id)
        .sort()
        .join(",")
    : "";
  const agentStatus = useAgentStatus(agentIds);
  const [dropFolder, setDropFolder] = useState(null),
    [editor, editFolder] = useState(null),
    [deleting, setDeleting] = useState(false),
    [moving, setMoving] = useState(null),
    [folderSearch, setFolderSearch] = useState(""),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState("");
  const catalogFolders = [...machineGroups, ...folders];
  const folder = catalogFolders.find((f) => f.id === folderId);
  const configured = new Set(hosts.map((h) => h.machineId).filter(Boolean));
  const unconfigured = [...machines.values()]
    .filter((m) => !configured.has(m.id))
    .map((machine) => ({
      id: "registered:" + machine.id,
      name:
        machine.name ||
        machine.privateAddresses?.[0] ||
        machine.publicAddresses?.[0] ||
        machine.id,
      machineId: machine.id,
      groupId: machine.groupId,
      machine,
      host:
        machine.privateAddresses?.[0] ||
        machine.publicAddresses?.[0] ||
        "Set up SSH",
    }));
  const shown = [
    ...filteredHosts,
    ...unconfigured.filter((h) =>
      [
        h.name,
        ...(h.machine.privateAddresses || []),
        ...(h.machine.publicAddresses || []),
      ].some((v) =>
        String(v).toLowerCase().includes(query.trim().toLowerCase()),
      ),
    ),
  ].filter(
    (h) =>
      !folder ||
      (folder.members
        ? folder.members.has(h.machineId)
        : h.groupId === folder.id),
  );
  const pendingHost =
    connectingHost && hosts.find((host) => host.id === connectingHost);
  if (pendingHost && !shown.some((host) => host.id === connectingHost))
    shown.unshift(pendingHost);
  const accessed = (host) =>
    recent[host.machineId ? "machine:" + host.machineId : "host:" + host.id] ||
    0;
  shown.sort(
    (a, b) =>
      accessed(b) - accessed(a) ||
      a.name.localeCompare(b.name, undefined, {
        numeric: true,
        sensitivity: "base",
      }) ||
      a.id.localeCompare(b.id),
  );
  const visibleFolders = catalogFolders.filter((f) =>
    f.name.toLowerCase().includes(query.trim().toLowerCase()),
  );
  const moveChoices = [{ id: null, name: "All Hosts" }, ...folders].filter(
    (f) => f.name.toLowerCase().includes(folderSearch.trim().toLowerCase()),
  );
  function countLabel(group) {
    const count = group.members
      ? [...group.members].filter((id) => machines.has(id)).length
      : [...hosts, ...unconfigured].filter((h) => h.groupId === group.id).length;
    return (
      count +
      " " +
      (group.members ? "machine" : "host") +
      (count === 1 ? "" : "s")
    );
  }
  async function run(fn) {
    if (busy) return;
    setBusy(true);
    setMessage("");
    try {
      await fn();
    } catch (err) {
      const msg = errorText(err, "Could not update the group.");
      if (editor || moving) setMessage(msg);
      else reportError(msg);
    } finally {
      setBusy(false);
    }
  }
  async function move(id, groupId) {
    await axios.patch("/api/ssh-hosts/" + encodeURIComponent(id) + "/group", {
      groupId,
    });
    if (id.startsWith("registered:")) {
      const machineId = id.slice("registered:".length);
      setMachines(old => old.map(m => m.id === machineId ? { ...m, groupId } : m));
    } else {
      setHosts(old => old.map(h => h.id === id ? { ...h, groupId } : h));
    }
    setMoving(null);
  }
  function close() {
    if (busy) return;
    editFolder(null);
    setDeleting(false);
    setMoving(null);
    setMessage("");
  }
  async function saveFolder() {
    const name = editor.name.trim();
    if (!name) return;
    const { data } = editor.id
      ? await axios.patch("/api/ssh-groups/" + encodeURIComponent(editor.id), {
          name,
        })
      : await axios.post("/api/ssh-groups", { name });
    setFolders((old) =>
      [...old.filter((f) => f.id !== data.id), data].sort((a, b) =>
        a.name.localeCompare(b.name),
      ),
    );
    editFolder(null);
  }
  async function removeFolder() {
    await axios.delete("/api/ssh-groups/" + encodeURIComponent(editor.id));
    setHosts((old) =>
      old.map((h) => (h.groupId === editor.id ? { ...h, groupId: null } : h)),
    );
    setMachines(old => old.map(m => m.groupId === editor.id ? { ...m, groupId: null } : m));
    setFolders((old) => old.filter((f) => f.id !== editor.id));
    editFolder(null);
    setDeleting(false);
  }
  return (
    <>
      {" "}
      <div
        role="tabpanel"
        aria-label="All Hosts"
        className="min-h-0 flex-1 overflow-y-auto bg-background text-foreground"
      >
        <header className="space-y-2 px-3 pt-3 sm:px-5">
          <label className="search-field w-full text-muted-foreground dark:bg-surface">
            <IconSearch size={16} />
            <input
              type="search"
              aria-label="Search hosts"
              placeholder="Find a host or group"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-10 w-full min-w-0 !border-0 !bg-transparent !p-0 text-base text-foreground !shadow-none sm:text-sm"
            />
          </label>
          <div className="flex items-center justify-between gap-2">
            <div className="inline-flex items-center rounded-md bg-control text-foreground">
              <Button
                aria-label="Add host"
                size="sm"
                variant="ghost"
                className="h-10 gap-1.5 rounded-r-none px-2.5 text-foreground sm:h-8"
                disabled={!ready}
                onClick={openChooser}
              >
                <IconPlus size={15} />
                New host
              </Button>
              <Menu position="bottom-start" withinPortal={false}>
                <Menu.Target>
                  <Button
                    aria-label="Host actions"
                    disabled={!ready}
                    size="sm"
                    variant="ghost"
                    className="h-10 rounded-l-none px-2 sm:h-8"
                  >
                    <IconChevronDown size={14} />
                  </Button>
                </Menu.Target>
                <Menu.Dropdown>
                  <Menu.Item
                    icon={<IconPlus size={15} />}
                    onClick={() => edit({})}
                  >
                    Use a custom address
                  </Menu.Item>
                  <Menu.Item
                    icon={<IconFolderPlus size={15} />}
                    onClick={() => editFolder({ id: null, name: "" })}
                  >
                    New group
                  </Menu.Item>
                </Menu.Dropdown>
              </Menu>
            </div>
            <Button
              size="icon"
              variant="ghost"
              title="Terminal settings"
              aria-label="Terminal settings"
              onClick={openSettings}
            >
              <IconSettings size={17} />
            </Button>
          </div>
        </header>
        <div className="px-3 pb-6 pt-4 sm:px-5">
          {errorNotice}
          {folder && (
            <div className="mb-4 flex items-center gap-2 text-sm">
              <button
                type="button"
                onClick={() => {
                  setFolderId(null);
                  setQuery("");
                }}
                className="font-medium text-primary"
              >
                All Hosts
              </button>
              <IconChevronRight size={15} />
              <span className="truncate">{folder.name}</span>
            </div>
          )}
          {!folder && visibleFolders.length > 0 && (
            <section className="mb-5">
              <h2 className="mb-2 text-xs font-semibold">Groups</h2>
              <ul className={grid}>
                {visibleFolders.map((f) => (
                  <li
                    key={f.id}
                    className={
                      tile +
                      (dropFolder === f.id
                        ? " ring-2 ring-inset ring-emerald-500"
                        : "")
                    }
                    onDragLeave={(e) => {
                      if (!e.currentTarget.contains(e.relatedTarget))
                        setDropFolder(null);
                    }}
                    onDragOver={(e) => {
                      if (
                        !f.members &&
                        e.dataTransfer.types.includes(dragType)
                      ) {
                        e.preventDefault();
                        setDropFolder(f.id);
                      }
                    }}
                    onDrop={(e) => {
                      setDropFolder(null);
                      const id = e.dataTransfer.getData(dragType);
                      if (id && !f.members) {
                        e.preventDefault();
                        run(() => move(id, f.id));
                      }
                    }}
                  >
                    <button
                      type="button"
                      aria-label={`Open ${f.members ? "machine group" : "group"} ${f.name}`}
                      onClick={() => {
                        setFolderId(f.id);
                        setQuery("");
                      }}
                      className="flex min-w-0 flex-1 items-center gap-3 p-3 text-left"
                    >
                      <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary dark:bg-primary/15 dark:text-blue-400">
                        <IconFolders size={21} />
                      </span>
                      <span className="min-w-0">
                        <strong className="block truncate text-sm">
                          {f.name}
                        </strong>
                        <small className="text-xs text-muted-foreground">
                          {countLabel(f)}
                        </small>
                      </span>
                    </button>
                    {!f.members && (
                      <button
                        type="button"
                        aria-label={`Edit group ${f.name}`}
                        className={action}
                        onClick={() => editFolder(f)}
                      >
                        <IconDots size={16} />
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}
          {ready && (shown.length > 0 || folder) && (
            <h1 className="mb-2 text-xs font-semibold">Hosts</h1>
          )}
          {shown.length ? (
            <ul className={grid}>
              {shown.map((host) => (
                <li
                  key={host.id}
                  className={tile}
                  draggable={connectingHost !== host.id}
                  onDragStart={(e) => {
                    e.dataTransfer.setData(dragType, host.id);
                    e.dataTransfer.effectAllowed = "move";
                  }}
                >
                  <button
                    type="button"
                    aria-label={
                      host.machine || host.hasCredentials === false
                        ? `Set up SSH for ${host.name}`
                        : `Connect to ${host.name}`
                    }
                    disabled={!ready || Boolean(connectingHost)}
                    aria-busy={connectingHost === host.id}
                    onClick={() =>
                      host.machine ? setupMachine(host.machine) : connect(host)
                    }
                    className="flex min-w-0 flex-1 items-center gap-3 rounded-l-xl bg-transparent px-3 py-3 text-left"
                  >
                    <HostBadge
                      machine={machines.get(host.machineId)}
                      busy={connectingHost === host.id}
                    />
                    <span className="min-w-0">
                      <span className="flex min-w-0 items-center gap-1.5">
                        <span className="truncate text-sm font-semibold leading-5">
                          {host.name}
                        </span>
                        {machines.get(host.machineId)?.kind !== "virtual_host" && (
                          <AgentStatus row={agentStatus[host.machineId]} />
                        )}
                      </span>
                      <span className="block truncate text-xs leading-5 text-muted-foreground">
                        {connectingHost === host.id ? (
                          <span
                            role="status"
                            title={pendingLabel || "Connecting…"}
                          >
                            {pendingLabel || "Connecting…"}
                          </span>
                        ) : (
                          <>
                            {host.username ? host.username + "@" : ""}
                            {host.host}
                            {host.port && Number(host.port) !== 22
                              ? `:${host.port}`
                              : ""}
                          </>
                        )}
                      </span>
                    </span>
                  </button>
                  {connectingHost === host.id && (
                    <Button
                      size="sm"
                      type="button"
                      variant="secondary"
                      aria-label="Cancel connection"
                      onClick={cancelConnection}
                    >
                      Cancel
                    </Button>
                  )}
                  {!host.machine && connectingHost !== host.id && (
                    <button
                      type="button"
                      className={action}
                      aria-label={`Edit ${host.name}`}
                      onClick={() => edit(host)}
                    >
                      <IconSettings size={16} />
                    </button>
                  )}
                  {connectingHost !== host.id &&
                    folders.length > 0 && (
                      <button
                        type="button"
                        className={action}
                        aria-label={`Move ${host.name} to group`}
                        onClick={() => {
                          setMoving(host);
                          setFolderSearch("");
                        }}
                      >
                        <IconFolderSymlink size={16} />
                      </button>
                    )}
                </li>
              ))}
            </ul>
          ) : ready &&
            !error &&
            !hosts.length &&
            !machines.size &&
            !folder &&
            !catalogFolders.length ? (
            <div className="mx-auto flex max-w-sm flex-col items-center px-3 py-10 text-center sm:py-16">
              <span className="mb-4 inline-flex h-12 w-12 items-center justify-center rounded-xl border border-border bg-surface text-foreground">
                <IconTerminal2 size={24} stroke={1.6} />
              </span>
              <h1 className="text-xl font-semibold tracking-tight">
                Connect your first host
              </h1>
              <p className="mb-5 mt-2 max-w-xs text-sm leading-6 text-muted-foreground">
                Choose a registered machine or enter an SSH address to open a
                terminal.
              </p>
              <Button onClick={openChooser}>
                <IconPlus size={16} /> Add SSH host
              </Button>
            </div>
          ) : ready &&
            !folder &&
            !query.trim() &&
            visibleFolders.length ? null : (
            <p role="status" className="py-4 text-sm text-muted-foreground">
              {!ready
                ? error
                  ? "Host list unavailable."
                  : "Loading hosts…"
                : folder && !query
                  ? "No hosts in this group."
                  : "No matching hosts."}
            </p>
          )}
        </div>
      </div>
      {editor && (
        <Dialog
          opened={active}
          title={
            deleting ? "Delete group" : editor.id ? "Edit group" : "New group"
          }
          onClose={close}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              run(deleting ? removeFolder : saveFolder);
            }}
          >
            {deleting ? (
              <p className="text-sm">
                Delete {editor.name}? Its hosts will return to All Hosts.
              </p>
            ) : (
              <label className="block text-sm">
                Group name
                <input
                  autoFocus
                  maxLength={80}
                  value={editor.name}
                  onChange={(e) =>
                    editFolder({ ...editor, name: e.target.value })
                  }
                  className="mt-1 block w-full rounded-lg border border-input bg-control p-2"
                />
              </label>
            )}
            {message && (
              <p
                role="alert"
                className="my-2 text-sm text-red-700 dark:text-red-300"
              >
                {message}
              </p>
            )}
            <div className="mt-4 flex justify-end gap-2">
              {editor.id && !deleting && (
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => setDeleting(true)}
                >
                  Delete group
                </Button>
              )}
              <Button disabled={busy || !editor.name.trim()} type="submit">
                {deleting ? "Confirm deletion" : "Save group"}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
      {moving && (
        <Dialog opened={active} title={`Move ${moving.name}`} onClose={close}>
          <input
            aria-label="Find group"
            placeholder="Find a group"
            className="mb-2 block w-full rounded-lg border border-input bg-control p-2"
            value={folderSearch}
            onChange={(e) => setFolderSearch(e.target.value)}
          />
          {!moveChoices.length && (
            <p
              role="status"
              className="px-2 py-2 text-sm text-muted-foreground"
            >
              No matching groups.
            </p>
          )}
          {moveChoices.map((f) => (
            <button
              type="button"
              disabled={busy}
              key={f.id || "root"}
              onClick={() => run(() => move(moving.id, f.id))}
              className="flex w-full items-center gap-2 rounded px-2 py-2 text-left text-sm hover:bg-accent"
            >
              <IconFolders size={16} />
              {f.name}
            </button>
          ))}
          {message && (
            <p
              role="alert"
              className="my-2 text-sm text-red-700 dark:text-red-300"
            >
              {message}
            </p>
          )}
        </Dialog>
      )}
    </>
  );
}
