import { useState } from "react";
import axios from "axios";
import {
  IconPlus,
  IconSearch,
  IconChevronRight,
  IconDots,
  IconFolderPlus,
  IconFolderSymlink,
  IconFolders,
  IconTerminal2,
  IconServer,
  IconSettings,
  IconLoader2,
} from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import MachineOsIcon from "@/components/ui/machine-os-icon";
import { errorText } from "./SshHostEditor";
const grid =
  "grid gap-2 [grid-template-columns:repeat(auto-fill,minmax(min(100%,16rem),1fr))]";
const tile =
  "group flex min-h-[4.25rem] min-w-0 items-center rounded-xl bg-white pr-1.5 shadow-sm transition-colors hover:bg-slate-100 dark:bg-[#2a2c40] dark:shadow-none dark:hover:bg-[#35384e]";
const action =
  "inline-flex h-10 w-8 shrink-0 items-center justify-center rounded-md text-slate-500 hover:text-slate-900 dark:text-[#afb3c9] dark:hover:text-white [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 [@media(hover:hover)]:group-focus-within:opacity-100";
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
  const color =
    distro === "ubuntu"
      ? "bg-[#b84120]"
      : os === "windows"
        ? "bg-[#176ca7]"
        : os === "macos"
          ? "bg-[#53597b]"
          : os === "linux"
            ? "bg-[#78542a]"
            : "bg-[#4e5692]";
  return (
    <span
      className={`inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl text-white ${color}`}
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
export default function HostCatalog({
  hosts,
  setHosts,
  machines,
  folders,
  setFolders,
  folderId,
  setFolderId,
  filteredHosts,
  ready,
  connectingHost,
  connect,
  edit,
  openChooser,
  query,
  setQuery,
  error,
  reportError,
  errorNotice,
}) {
  const [dropFolder, setDropFolder] = useState(null),
    [editor, editFolder] = useState(null),
    [deleting, setDeleting] = useState(false),
    [moving, setMoving] = useState(null),
    [folderSearch, setFolderSearch] = useState(""),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState("");
  const folder = folders.find((f) => f.id === folderId);
  const shown = filteredHosts.filter((h) =>
    folder ? h.groupId === folder.id : query.trim() || !h.groupId,
  );
  const visibleFolders = folders.filter((f) =>
    f.name.toLowerCase().includes(query.trim().toLowerCase()),
  );
  const moveChoices = [{ id: null, name: "All hosts" }, ...folders].filter(
    (f) => f.name.toLowerCase().includes(folderSearch.trim().toLowerCase()),
  );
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
    setHosts((old) => old.map((h) => (h.id === id ? { ...h, groupId } : h)));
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
    setFolders((old) => old.filter((f) => f.id !== editor.id));
    editFolder(null);
    setDeleting(false);
  }
  return (
    <>
      {" "}
      <div
        role="tabpanel"
        aria-label="My machines"
        className="min-h-0 flex-1 overflow-y-auto bg-slate-50 text-slate-900 dark:bg-[#1d1f30] dark:text-[#f2f3fa]"
      >
        <header className="flex min-h-14 flex-wrap items-center gap-2 border-b border-slate-200 bg-white/60 px-3 py-2 dark:border-[#323448] dark:bg-[#242638] sm:px-5">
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
          <Button
            size="sm"
            variant="outline"
            className="h-10 gap-1.5 rounded-lg px-3 sm:h-9"
            disabled={!ready}
            onClick={() => editFolder({ id: null, name: "" })}
          >
            <IconFolderPlus size={16} />
            New group
          </Button>
          {(hosts.length > 0 || folders.length > 0) && (
            <label className="flex min-w-0 basis-full items-center sm:flex-1 sm:basis-auto gap-2 rounded-lg bg-slate-100 px-2 dark:bg-[#303347] sm:max-w-xs">
              <IconSearch size={15} />
              <input
                type="search"
                aria-label="Search hosts"
                placeholder="Find a host or group"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="h-9 w-full min-w-0 !border-0 !bg-transparent !p-0 text-base !shadow-none sm:text-sm"
              />
            </label>
          )}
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
                All hosts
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
                      if (e.dataTransfer.types.includes(dragType)) {
                        e.preventDefault();
                        setDropFolder(f.id);
                      }
                    }}
                    onDrop={(e) => {
                      setDropFolder(null);
                      const id = e.dataTransfer.getData(dragType);
                      if (id) {
                        e.preventDefault();
                        run(() => move(id, f.id));
                      }
                    }}
                  >
                    <button
                      type="button"
                      aria-label={`Open group ${f.name}`}
                      onClick={() => {
                        setFolderId(f.id);
                        setQuery("");
                      }}
                      className="flex min-w-0 flex-1 items-center gap-3 p-3 text-left"
                    >
                      <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[#0b587f] text-white">
                        <IconFolders size={21} />
                      </span>
                      <span className="min-w-0">
                        <strong className="block truncate text-sm">
                          {f.name}
                        </strong>
                        <small className="text-xs text-muted-foreground">
                          {hosts.filter((h) => h.groupId === f.id).length} hosts
                        </small>
                      </span>
                    </button>
                    <button
                      type="button"
                      aria-label={`Edit group ${f.name}`}
                      className={action}
                      onClick={() => editFolder(f)}
                    >
                      <IconDots size={16} />
                    </button>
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
                  draggable
                  onDragStart={(e) => {
                    e.dataTransfer.setData(dragType, host.id);
                    e.dataTransfer.effectAllowed = "move";
                  }}
                >
                  <button
                    type="button"
                    aria-label={`Connect to ${host.name}`}
                    disabled={!ready || Boolean(connectingHost)}
                    aria-busy={connectingHost === host.id}
                    onClick={() => connect(host)}
                    className="flex min-w-0 flex-1 items-center gap-3 rounded-l-xl bg-transparent px-3 py-3 text-left"
                  >
                    <HostBadge
                      machine={machines.get(host.machineId)}
                      busy={connectingHost === host.id}
                    />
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
                  </button>
                  <button
                    type="button"
                    className={action}
                    aria-label={`Edit ${host.name}`}
                    onClick={() => edit(host)}
                  >
                    <IconSettings size={16} />
                  </button>
                  {folders.length > 0 && (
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
          ) : ready && !error && !hosts.length && !folder && !folders.length ? (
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
                  : "No matching saved hosts."}
            </p>
          )}
        </div>
      </div>
      {editor && (
        <Dialog
          opened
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
                Delete {editor.name}? Its hosts will return to All hosts.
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
        <Dialog opened title={`Move ${moving.name}`} onClose={close}>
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
