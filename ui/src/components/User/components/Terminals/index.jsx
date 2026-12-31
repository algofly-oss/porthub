import { useMantineColorScheme } from "@mantine/core";
import { useCallback, useContext, useEffect, useRef, useState } from "react";
import axios from "axios";
import { useSelector } from "react-redux";
import { SocketContext } from "@/shared/contexts/socket";
import { authSelector } from "@/redux/features/authSlice";
import ThemeSettings from "./ThemeSettings";
import { paneLayout, paneGeometry } from "./pane-layout.mjs";
import { tabDragPreview } from "./tab-drag.mjs";
import { terminalTheme } from "./themes.mjs";
import {
  IconAlertCircle,
  IconArrowBarToRight,
  IconGripVertical,
  IconHierarchy2,
  IconDeviceFloppy,
  IconCheck,
  IconLoader2,
  IconPlus,
  IconPencil,
  IconMinus,
  IconRotateClockwise,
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
import TerminalDictation from "./TerminalDictation";
import ShareTerminal from "./ShareTerminal";
import TabActions from "./TabActions";
import Loading from "./Loading";
import { retryDelay, shouldRetryConnection } from "./retry.mjs";
import { WorkspaceSync, accountWorkspace, emptyWorkspace, clearTerminalBrowserState } from "./workspace-sync.mjs";
import HostCatalog from "./HostCatalog";
import {
  DEFAULT_FONT_SIZE, MIN_FONT_SIZE, MAX_FONT_SIZE, terminalFontSize,
  recoverSessions,
  restoreLayout,
  rememberTitle,
  restoreTitles,
  moveGroup,
  detach,
  dropPane,
  removeSession,
  replaceSession,
} from "./layout.mjs";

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
function HostSearch({ name, value, onChange, autoFocus = false, ...props }) {
  return (
    <label className="search-field flex max-w-md items-center gap-2 rounded-lg border border-transparent bg-control px-2.5 text-muted-foreground">
      <IconSearch size={16} />
      <input
        type="search"
        {...props}
        aria-label={name}
        placeholder={name}
        autoFocus={autoFocus}
        data-autofocus={autoFocus || undefined}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-10 min-w-0 flex-1 !appearance-none !rounded-none !border-0 !bg-transparent !p-0 text-base text-foreground !shadow-none !outline-none !ring-0 md:text-sm"
      />
    </label>
  );
}
function ConnectionSpinner() {
  return <IconLoader2 size={14} aria-hidden="true" className="shrink-0 motion-safe:animate-spin" />;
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
const revealHeaderActions = "pointer-events-none opacity-0 group-hover/font:pointer-events-auto group-hover/font:opacity-100 group-focus-within/font:pointer-events-auto group-focus-within/font:opacity-100 [@media(hover:none)]:pointer-events-auto [@media(hover:none)]:opacity-100";
function FontControls({ size, change, save, saved, saving, inMenu }) {
  const button = inMenu ? "h-11 w-11" : "h-7 w-7 rounded-md md:h-7 md:w-7";
  return (
    <div role="group" aria-label="Terminal font size"
      className={inMenu ? "mt-1 grid grid-cols-4 justify-items-center border-t border-border pt-1" :
        "absolute right-3 top-2 z-10 hidden rounded-lg border border-border bg-dialog p-0.5 text-foreground opacity-0 hover:opacity-100 focus-within:opacity-100 [@media(min-width:640px)_and_(hover:hover)]:flex"}
      onMouseDown={event => event.preventDefault()}>
      {inMenu && (
        <div className="col-span-4 flex w-full justify-between px-3 pt-1 text-sm">
          Font size <span className="tabular-nums text-muted-foreground">{size} px</span>
        </div>
      )}
      <IconButton label="Decrease font size" role={inMenu ? "menuitem" : undefined} className={button} disabled={size <= MIN_FONT_SIZE} onClick={() => change(-1)}>
        <IconMinus size={15} />
      </IconButton>
      <IconButton label="Increase font size" role={inMenu ? "menuitem" : undefined} className={button} disabled={size >= MAX_FONT_SIZE} onClick={() => change(1)}>
        <IconPlus size={15} />
      </IconButton>
      <IconButton label="Reset font size" title={`Reset font size to ${DEFAULT_FONT_SIZE} px (currently ${size} px)`}
        role={inMenu ? "menuitem" : undefined} className={button} disabled={size === DEFAULT_FONT_SIZE} onClick={() => change(0)}>
        <IconRotateClockwise size={15} />
      </IconButton>
      <IconButton label="Save font size for new terminals"
        title={saved ? `New terminals open at ${size} px` : `Save ${size} px for new terminals`}
        role={inMenu ? "menuitem" : undefined} className={button} disabled={saved || saving} onClick={save}>
        {saving ? <ConnectionSpinner /> : saved ? <IconCheck size={15} /> : <IconDeviceFloppy size={15} />}
      </IconButton>
    </div>
  );
}
export default function Terminals({ owner, active, keyboardRecording }) {
  const { colorScheme } = useMantineColorScheme();
  const preferences = useSelector(authSelector)?.preferences;
  const socket = useContext(SocketContext);

  const [themeSettings, setThemeSettings] = useState(false);
  const workspaceSync = useRef(null);
  const titles = useRef({});
  const [newTerminalFontSize, setNewTerminalFontSize] = useState(DEFAULT_FONT_SIZE);
  const [confirmedFontSize, setConfirmedFontSize] = useState(DEFAULT_FONT_SIZE);
  const [syncError, setSyncError] = useState("");
  const latestWorkspace = useRef({});
  const [machineGroups, setMachineGroups] = useState([]);
  const [folders, setFolders] = useState([]),
    [folderId, setFolderId] = useState(null);
  const [query, setQuery] = useState("");
  const [choosing, setChoosing] = useState(false);
  const [pickerStatus, setPickerStatus] = useState("loading");
  const [pickerRetry, retryPicker] = useState(0);
  useEffect(() => {
    if (!active || !choosing) return;
    const controller = new AbortController();
    axios
      .get("/api/ssh-hosts", {
        signal: controller.signal,
        headers: { "Cache-Control": "no-cache" },
      })
      .then(({ data }) => {
        if (controller.signal.aborted) return;
        if (!Array.isArray(data.machines))
          throw new Error("Missing registered machines");
        setMachines(data.machines);
        setPickerStatus("ready");
      })
      .catch(() => {
        if (!controller.signal.aborted) setPickerStatus("error");
      });
    return () => controller.abort();
  }, [active, choosing, pickerRetry, owner]);
  const [machineQuery, setMachineQuery] = useState("");
  const [hosts, setHosts] = useState([]),
    [machines, setMachines] = useState([]);
  const [recent, setRecent] = useState({});
  const recentRef = useRef({});
  function touchHost(host) {
    if (!host || !owner) return;
    const known = new Set([
      ...hosts.map((h) =>
        h.machineId ? "machine:" + h.machineId : "host:" + h.id,
      ),
      ...machines.map((m) => "machine:" + m.id),
    ]);
    const id = host.machineId ? "machine:" + host.machineId : "host:" + host.id;
    const entries = Object.entries(recentRef.current)
      .filter(([k, time]) => k !== id && known.has(k) && Number.isFinite(time))
      .sort((a, b) => b[1] - a[1])
      .slice(0, 511);
    const next = Object.fromEntries([[id, Date.now()], ...entries]);
    recentRef.current = next;
    setRecent(next);
  }
  function activateTab(tab) {
    const session = byId.get(tab.focus);
    touchHost(hosts.find((h) => h.id === session?.hostId));
    setLayout((old) => ({ ...old, active: tab.id }));
  }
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
    (!host.machineId || machineById.has(host.machineId)) && matches([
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
  const [highlightedMachine, highlightMachine] = useState(null);
  const selectedMachine =
    filteredMachines.find((m) => m.id === highlightedMachine) ||
    filteredMachines[0];
  useEffect(() => {
    if (active && choosing && selectedMachine) {
      document
        .getElementById("ssh-choice-" + selectedMachine.id)
        ?.scrollIntoView({ block: "nearest" });
    }
  }, [choosing, selectedMachine?.id]);
  function activateMachine(machine) {
    const profile = hosts.find((host) => host.machineId === machine.id);
    if (profile) {
      setChoosing(false);
      connect(profile);
    } else {
      chooseHost(suggestedHost(machine));
    }
  }
  function pickerKey(event) {
    if (
      !selectedMachine ||
      event.nativeEvent.isComposing ||
      event.nativeEvent.keyCode === 229
    )
      return;
    if (event.key === "Enter") {
      event.preventDefault();
      activateMachine(selectedMachine);
    } else if (event.key === "Home" || event.key === "End") {
      event.preventDefault();
      highlightMachine(
        filteredMachines[event.key === "Home" ? 0 : filteredMachines.length - 1]
          .id,
      );
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const index =
        filteredMachines.indexOf(selectedMachine) +
        (event.key === "ArrowDown" ? 1 : -1);
      highlightMachine(
        filteredMachines[
          Math.max(0, Math.min(index, filteredMachines.length - 1))
        ].id,
      );
    }
  }
  function openChooser() {
    setPickerStatus("loading");
    highlightMachine(null);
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
  const [streamPhases, setStreamPhases] = useState({});
  const streamState = useCallback(
    (id, phase) =>
      setStreamPhases((previous) => {
        if (previous[id] === phase) return previous;
        const next = { ...previous };
        if (phase) next[id] = phase;
        else delete next[id];
        return next;
      }),
    [],
  );
  const [sessions, setSessions] = useState([]),
    [layout, setLayout] = useState(empty),
    [ready, setReady] = useState(false),
    [retry, setRetry] = useState(0);
  useEffect(() => {
    const ctl = new AbortController();
    async function getMemberships() {
      const params = { options: true, page_size: 100 };
      const page = (n) =>
        axios.get("/api/inventory/machines", {
          signal: ctl.signal,
          params: { ...params, page: n },
        });
      const [groups, first] = await Promise.all([
        axios.get("/api/groups/list", { signal: ctl.signal }),
        page(1),
      ]);
      const records = [...(first.data.data || [])];
      for (let n = 2; n <= (first.data.pagination?.pages || 1); n++)
        records.push(...(await page(n)).data.data);
      const members = new Map();
      for (const m of records)
        for (const gid of m.group_ids || []) {
          if (!members.has(gid)) members.set(gid, new Set());
          members.get(gid).add(m._id);
        }
      if (!ctl.signal.aborted)
        setMachineGroups(
          (groups.data.data || []).map((g) => ({
            ...g,
            id: "machine-group:" + g._id,
            members: members.get(g._id) || new Set(),
          })),
        );
    }
    getMemberships().catch(() => {
      if (!ctl.signal.aborted) setMachineGroups([]);
    });
    return () => ctl.abort();
  }, [owner, retry]);
  const [error, setError] = useState(""),
    [connectingHost, setConnectingHost] = useState(null);
  const activeConnection = useRef(null),
    mounted = useRef(true);
  const [pendingLabel, setPendingLabel] = useState("");
  const [missing, setMissing] = useState([]);
  const recoveryTimers = useRef(new Map());
  const onRevoked = useCallback((id) => {
    setSessions((all) =>
      all.map((s) => (s.id === id ? { ...s, revoked: true } : s)),
    );
  }, []);
  const onMissing = useCallback((id) => {
    setSessions((all) =>
      all.map((s) =>
        s.id === id
          ? { ...s, recovering: true, recoveryError: "", retryScheduled: false }
          : s,
      ),
    );
    setMissing((old) => (old.includes(id) ? old : [...old, id]));
  }, []);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      for (const { timer } of recoveryTimers.current.values())
        clearTimeout(timer);
      recoveryTimers.current.clear();
      activeConnection.current?.abort();
    };
  }, []);
  const [settings, setSettings] = useState(null),
    [challenge, setChallenge] = useState(null),
    [ending, setEnding] = useState(null);
  const [closing, setClosing] = useState(false),
    [closeError, setCloseError] = useState("");
  const [rename, setRename] = useState(null);
  const [menu, setMenu] = useState(null);
  const terminalActions = useRef(new Map());
  const [broadcastGroup, setBroadcastGroup] = useState(null);
  useEffect(() => {
    if (broadcastGroup && !layout.groups.some(g => g.id === broadcastGroup && g.split && g.ids.length > 1))
      setBroadcastGroup(null);
  }, [layout.groups, broadcastGroup]);
  const [sharingId, setSharingId] = useState(null);
  const dismissMenu = useCallback(() => setMenu(null), []);
  const hold = useRef(null);
  const tabTouch = useRef(null);
  const suppressTabClick = useRef(null);
  function cancelHold() {
    clearTimeout(hold.current?.timer);
    hold.current = null;
  }
  useEffect(() => () => clearTimeout(hold.current?.timer), []);
  const menuGroup = layout.groups.find((g) => g.id === menu?.id);
  const duplicateHost =
    menuGroup &&
    hosts.find(
      (h) => h.id === sessions.find((s) => s.id === menuGroup.focus)?.hostId,
    );
  const [shellSlots, setShellSlots] = useState({});
  const registerSlot = useCallback((id, node) => setShellSlots(old => {
    if (old[id] === node || (!node && !old[id])) return old;
    const next = {...old};
    if (node) next[id] = node;
    else delete next[id];
    return next;
  }), []);
  const [layoutDragging, setLayoutDragging] = useState(false);
  const [drop, setDrop] = useState(null),
    tabstrip = useRef(null),
    draggedGroup = useRef(null),
    draggedPane = useRef(null),
    dragPreview = useRef(null),
    resize = useRef(null),
    area = useRef(null);
  useEffect(() => () => dragPreview.current?.remove(), []);
  latestWorkspace.current = { sessions, hosts };
  useEffect(() => {
    if (!owner) return;
    let alive = true;
    const controller = new AbortController();
    // WebKit can wake a pending sync after beforeunload, while XHR is already
    // forbidden. A new frame resumes it if navigation is cancelled.
    let leaving;
    const beforeUnload = () => {
      leaving = new Promise(resolve => requestAnimationFrame(resolve)).then(() => { leaving = null; });
    };
    window.addEventListener("beforeunload", beforeUnload);
    const endpoint = "/api/auth/ui-state/terminals";
    const config = { signal: controller.signal };
    const sync = new WorkspaceSync({
      read: async () => {
        if (leaving) await leaving;
        const { data } = await axios.get(endpoint, config);
        if (alive) setConfirmedFontSize(terminalFontSize(data.state?.layout?.newTerminalFontSize));
        return data;
      },
      write: async value => {
        if (leaving) await leaving;
        const { data } = await axios.put(endpoint, value, config);
        if (alive) setConfirmedFontSize(terminalFontSize(data.state?.layout?.newTerminalFontSize));
        clearTerminalBrowserState(owner);
        return data;
      },
      changed: state => {
        if (!alive) return;
        const current = latestWorkspace.current;
        const wanted = new Set(state.layout.sessionRefs.map(ref => ref.workspaceId || ref.id));
        const retained = current.sessions.filter(session => wanted.has(session.workspaceId || session.id));
        const all = recoverSessions(state.layout, retained, current.hosts);
        setNewTerminalFontSize(terminalFontSize(state.layout.newTerminalFontSize));
        titles.current = state.titles;
        recentRef.current = state.recent;
        setRecent(state.recent);
        setSessions(all);
        setLayout(restoreTitles(restoreLayout(state.layout, all), all, state.titles));
        setMissing(all.filter(session => session.recovering).map(session => session.id));
      },
      failed: message => { if (alive) setSyncError(message); },
    });
    workspaceSync.current = sync;
    setReady(false);
    setError("");
    Promise.all([axios.get(base, config), axios.get("/api/ssh-hosts", config), sync.read()])
      .then(([{ data }, { data: catalog }, record]) => {
        if (!alive) return;
        const saved = record.state || emptyWorkspace();
        const all = recoverSessions(saved.layout, data.sessions, catalog.hosts);
        const restored = restoreTitles(restoreLayout(saved.layout, all), all, saved.titles);
        const initialFontSize = terminalFontSize(saved.layout.newTerminalFontSize);
        setNewTerminalFontSize(initialFontSize);
        titles.current = saved.titles;
        recentRef.current = saved.recent;
        setRecent(saved.recent);
        setHosts(catalog.hosts);
        setFolders(catalog.groups || []);
        setMachines(catalog.machines);
        setSessions(all);
        setLayout(restored);
        setMissing(all.filter(session => session.recovering).map(session => session.id));
        const state = accountWorkspace(restored, all, saved.titles, saved.recent, initialFontSize);
        sync.initialize(record, state);
        clearTerminalBrowserState(owner);
        setReady(true);
        void sync.sync();
      })
      .catch(err => { if (alive) setError(errorText(err, "Could not load your saved terminal workspace.")); });
    const refresh = () => { if (!document.hidden) void sync.sync(); };
    const timer = setInterval(refresh, 3000);
    window.addEventListener("online", refresh);
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      alive = false;
      sync.close();
      controller.abort();
      clearInterval(timer);
      window.removeEventListener("beforeunload", beforeUnload);
      window.removeEventListener("online", refresh);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
      if (workspaceSync.current === sync) workspaceSync.current = null;
    };
  }, [owner, retry]);
  useEffect(() => {
    if (ready) workspaceSync.current?.edit(accountWorkspace(layout, sessions, titles.current, recent, newTerminalFontSize));
  }, [ready, layout, sessions, recent, newTerminalFontSize]);
  // Catalog changes must not recreate live terminal sessions or reset their layout.
  useEffect(() => {
    if (!active || !ready) return;
    const controller = new AbortController();
    let loading = false;
    async function refreshCatalog() {
      if (document.hidden || loading) return;
      loading = true;
      try {
        const { data } = await axios.get("/api/ssh-hosts", {
          signal: controller.signal,
          headers: { "Cache-Control": "no-cache" },
        });
        if (!controller.signal.aborted && Array.isArray(data.hosts) && Array.isArray(data.machines)) {
          setHosts(data.hosts);
          setMachines(data.machines);
          setFolders(data.groups || []);
        }
      } catch {
        // Retain the last successful catalog during a transient network failure.
      } finally {
        loading = false;
      }
    }
    refreshCatalog();
    const timer = layout.active === "catalog" ? setInterval(refreshCatalog, 60000) : null;
    document.addEventListener("visibilitychange", refreshCatalog);
    window.addEventListener("focus", refreshCatalog);
    socket?.on("/stc/machines/config-changed", refreshCatalog);
    return () => {
      controller.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refreshCatalog);
      window.removeEventListener("focus", refreshCatalog);
      socket?.off("/stc/machines/config-changed", refreshCatalog);
    };
  }, [active, ready, owner, layout.active, socket]);
  const ownerSessions = new Map(sessions.map(s => [s.workspaceId || s.id, s]));
  const tabs = layout.groups.filter(g => !ownerSessions.has(g.panelOwner));
  const selectedGroup = layout.groups.find(g => g.id === layout.active);
  const selectedOwner = ownerSessions.get(selectedGroup?.panelOwner);
  const group = selectedOwner ? tabs.find(g => g.ids.includes(selectedOwner.id)) : selectedGroup;
  useEffect(() => {
    if (!active) return;
    const selected = tabstrip.current?.querySelector('[aria-selected="true"]');
    const target = selected?.closest("[data-tab-slot]") || selected;
    if (!target) return;
    const reveal = () => target.scrollIntoView({ block: "nearest", inline: "nearest" });
    reveal();
    const observer = new ResizeObserver(reveal);
    observer.observe(target);
    return () => observer.disconnect();
  }, [active, layout.active, layout.groups.length]);
  const byId = new Map(sessions.map((s) => [s.id, s]));
  const hostThemes = new Map(hosts.map((h) => [h.id, h.terminalTheme]));
  const hostNames = new Map(hosts.map((h) => [h.id, h.name]));
  const byName = new Map();
  const labels = new Map();
  for (const session of sessions) {
    const name =
      hostNames.get(session.hostId) ||
      session.name ||
      session.machineName ||
      session.username ||
      "SSH terminal";
    if (!byName.has(name)) byName.set(name, []);
    byName.get(name).push(session);
  }
  for (const [name, items] of byName) {
    items.sort(
      (a, b) =>
        String(a.createdAt ?? "").localeCompare(
          String(b.createdAt ?? ""),
          undefined,
          { numeric: true },
        ) || a.id.localeCompare(b.id),
    );
    items.forEach((session, i) =>
      labels.set(session.id, items.length > 1 ? `${name} (${i + 1})` : name),
    );
  }
  function title(id) {
    return labels.get(id) || "SSH terminal";
  }
  function isConnecting(id) {
    const session = byId.get(id);
    if (session?.recovering)
      return challenge?.missingId !== id && (!session.recoveryError || session.retryScheduled);
    return ["connecting", "waiting", "replacing"].includes(streamPhases[id]);
  }
  function requestClose(id) {
    if (byId.get(id)?.recovering) {
      if (activeConnection.current?.missingId === id) cancelConnection();
      if (challenge?.missingId === id) setChallenge(null);
      sessionEnded(id);
      return;
    }
    setCloseError("");
    setEnding(id);
  }
  function groupTitle(g) {
    if (g.ids.length === 1 && g.sessionTitles?.[g.ids[0]]) return g.sessionTitles[g.ids[0]];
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
    const renamed = layout.groups.find(g => g.id === rename.id);
    if (!renamed) return;
    // Names are keyed by stable workspace identity and merged independently
    // from tab order and transient SSH connection IDs.
    const paneId = rename.paneId;
    if (paneId && !renamed.ids.includes(paneId)) return;
    const target = paneId ? {id: paneId, ids: [paneId]} : renamed;
    titles.current = rememberTitle(titles.current, target, sessions, name);
    setLayout((old) => ({
      ...old,
      groups: old.groups.map((g) => {
        if (g.id !== rename.id) return g;
        if (paneId) return { ...g, sessionTitles: { ...g.sessionTitles, [paneId]: name } };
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
  function changeFiles(id, update) {
    setSessions(all => all.map(session => session.id === id
      ? { ...session, files: { ...session.files, ...update } } : session));
  }
  function fontControls(id, inMenu = false) {
    const size = terminalFontSize(byId.get(id)?.fontSize);
    const change = delta => setSessions(all => all.map(session => {
      if (session.id !== id) return session;
      const next = delta ? terminalFontSize(session.fontSize) + delta : DEFAULT_FONT_SIZE;
      return { ...session, fontSize: Math.max(MIN_FONT_SIZE, Math.min(MAX_FONT_SIZE, next)) };
    }));
    const save = () => {
      const sync = workspaceSync.current;
      if (!sync) return;
      setNewTerminalFontSize(size);
      sync.edit(accountWorkspace(layout, sessions, titles.current, recent, size));
      void sync.sync();
    };
    return <FontControls inMenu={inMenu} size={size} change={change} save={save}
      saved={size === newTerminalFontSize && size === confirmedFontSize}
      saving={size === newTerminalFontSize && size !== confirmedFontSize && !syncError} />;
  }
  function patchGroup(fn) {
    setLayout((old) => ({
      ...old,
      groups: old.groups.map((g) => (g.id === old.active ? fn(g) : g)),
    }));
  }
  function clearRecoveryTimer(id) {
    clearTimeout(recoveryTimers.current.get(id)?.timer);
    recoveryTimers.current.delete(id);
  }
  function pauseRecovery(id, message) {
    clearRecoveryTimer(id);
    setSessions((all) =>
      all.map((s) =>
        s.id === id
          ? { ...s, recoveryError: message, retryScheduled: false }
          : s,
      ),
    );
  }
  function scheduleRecovery(id, name) {
    const attempt = recoveryTimers.current.get(id)?.attempt || 0;
    clearRecoveryTimer(id);
    const delay = retryDelay(attempt);
    const message = `Could not reach ${name}. Retrying in ${Math.ceil(delay / 1000)}s…`;
    setSessions((all) =>
      all.map((s) =>
        s.id === id
          ? { ...s, recoveryError: message, retryScheduled: true }
          : s,
      ),
    );
    const timer = setTimeout(() => onMissing(id), delay);
    recoveryTimers.current.set(id, { timer, attempt: attempt + 1 });
  }
  async function connect(
    target,
    requestId = newRequestId(),
    trust,
    missingId = null,
    panelId = null,
  ) {
    if (activeConnection.current || !ready) return;
    if (target.hasCredentials === false) {
      if (missingId)
        pauseRecovery(missingId, "Set up SSH credentials to reconnect.");
      else chooseHost(target);
      return;
    }
    const controller = new AbortController();
    controller.missingId = missingId;
    activeConnection.current = controller;
    setError("");
    setConnectingHost(target.id);
    setChallenge(null);
    setPendingLabel(missingId ? `Opening a new shell on ${target.name}…` : "");
    const firstUseHops = new Set();
    const payload = {
      hostId: target.id,
      workspaceId: missingId
        ? byId.get(missingId)?.workspaceId || requestId
        : requestId,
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
    try {
      for (let attempt = 0; !controller.signal.aborted; attempt++) {
        try {
          const { data } = await axios.post(base, payload);
          if (controller.signal.aborted) {
            if (mounted.current)
              await axios
                .delete(base + "/" + encodeURIComponent(data.id))
                .catch(() => {});
            return;
          }
          if (!missingId) touchHost(target);
          else clearRecoveryTimer(missingId);
          setSessions((old) => [
            ...old.filter((s) => s.id !== missingId && s.id !== data.id).map(s => s.id === panelId
              ? {...s, files: {...s.files, shell: data.workspaceId || payload.workspaceId}} : s),
            { ...data, workspaceId: data.workspaceId || payload.workspaceId,
              files: missingId ? old.find(s => s.id === missingId)?.files : undefined,
              fontSize: missingId ? old.find(s => s.id === missingId)?.fontSize : newTerminalFontSize },
          ]);
          setLayout((old) =>
            missingId
              ? replaceSession(old, missingId, data.id)
              : {
                  groups: old.groups.some((g) => g.ids.includes(data.id))
                    ? old.groups
                    : [
                        ...old.groups,
                        {
                          id: data.id,
                          ids: [data.id],
                          focus: data.id,
                          split: false,
                          ...(panelId && {panelOwner: byId.get(panelId)?.workspaceId || panelId}),
                        },
                      ],
                  active: panelId ? old.active :
                    old.groups.find((g) => g.ids.includes(data.id))?.id ||
                    data.id,
                },
          );
          return;
        } catch (err) {
          if (controller.signal.aborted) return;
          const detail = err.response?.data?.detail;
          if (
            err.response?.status === 409 &&
            detail?.code === "host_key_confirmation_required"
          ) {
            const hop = JSON.stringify([
              detail.hostId,
              detail.hopIndex ?? null,
            ]);
            if (
              detail.previousFingerprint === null &&
              detail.hostId &&
              detail.fingerprint &&
              !firstUseHops.has(hop) &&
              firstUseHops.size < 9
            ) {
              firstUseHops.add(hop);
              Object.assign(payload, {
                trustedHostId: detail.hostId,
                trustedHopIndex: detail.hopIndex ?? null,
                trustedFingerprint: detail.fingerprint,
              });
              continue;
            }
            setChallenge({ ...detail, target, requestId, missingId, panelId });
            return;
          }
          if (
            typeof detail === "string" &&
            /save ssh credentials/i.test(detail)
          ) {
            if (missingId)
              pauseRecovery(missingId, "Set up SSH credentials to reconnect.");
            else setSettings(target);
            return;
          }
          if (missingId) {
            if (shouldRetryConnection(err))
              scheduleRecovery(missingId, target.name);
            else
              pauseRecovery(
                missingId,
                errorText(err, "Could not reconnect to the SSH host."),
              );
            return;
          }
          if (!shouldRetryConnection(err)) {
            setError(errorText(err, "Could not open the terminal."));
            return;
          }
          const delay = retryDelay(attempt);
          setPendingLabel(
            `Could not reach ${target.name}. Retrying in ${Math.max(1, Math.ceil(delay / 1000))}s…`,
          );
          await new Promise((resolve) => {
            const finish = () => {
              clearTimeout(timer);
              controller.signal.removeEventListener("abort", finish);
              resolve();
            };
            const timer = setTimeout(finish, delay);
            controller.signal.addEventListener("abort", finish, { once: true });
          });
          if (!controller.signal.aborted)
            setPendingLabel(`Connecting to ${target.name}…`);
        }
      }
    } finally {
      if (activeConnection.current === controller) {
        activeConnection.current = null;
        if (mounted.current) {
          setConnectingHost(null);
          setPendingLabel("");
        }
      }
    }
  }
  useEffect(() => {
    if (
      !missing.length ||
      activeConnection.current ||
      connectingHost ||
      challenge ||
      !ready
    )
      return;
    const id = missing[0],
      session = byId.get(id);
    setMissing((old) => old.filter((other) => other !== id));
    const profile = hosts.find((h) => h.id === session?.hostId);
    if (profile)
      connect(
        profile,
        /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(id)
          ? id
          : newRequestId(),
        null,
        id,
      );
    else if (session) {
      sessionEnded(id);
      setError(
        "The previous shell ended. Its SSH host profile is no longer available.",
      );
    }
  }, [missing, connectingHost, challenge, ready, hosts]);
  function cancelConnection() {
    const active = activeConnection.current;
    if (!active) return;
    active.abort();
    activeConnection.current = null;
    setConnectingHost(null);
    setPendingLabel("");
    if (active.missingId)
      pauseRecovery(active.missingId, "Reconnection paused.");
  }
  function cancelTrust() {
    if (challenge?.missingId)
      pauseRecovery(challenge.missingId, "Host key confirmation cancelled.");
    setChallenge(null);
  }
  async function closeSession() {
    if (closing || !ending) return;
    const id = ending;
    setClosing(true);
    setCloseError("");
    if (activeConnection.current?.missingId === id) cancelConnection();
    try {
      await axios.delete(base + "/" + encodeURIComponent(id));
    } catch (err) {
      if (err.response?.status !== 404) {
        setCloseError(errorText(err, "Could not close the session."));
        return;
      }
    } finally {
      setClosing(false);
    }
    sessionEnded(id);
  }
  function sessionEnded(id) {
    clearRecoveryTimer(id);
    setMissing((old) => old.filter((value) => value !== id));
    setEnding((current) => (current === id ? null : current));
    setSessions((old) => old.filter((s) => s.id !== id));
    setLayout((old) => removeSession(old, id));
  }
  function paneTarget(element, x, y) {
    const bounds = element.getBoundingClientRect();
    const dx = (x - bounds.left) / bounds.width - 0.5;
    const dy = (y - bounds.top) / bounds.height - 0.5;
    const side =
      Math.abs(dy) > Math.abs(dx)
        ? dy < 0
          ? "top"
          : "bottom"
        : dx < 0
          ? "left"
          : "right";
    return {
      type: "merge",
      id: group.id,
      paneId: element.dataset.sshPane,
      side,
    };
  }
  function dropType(target, clientX) {
    const r = target.getBoundingClientRect(),
      x = (clientX - r.x) / r.width;
    return x < 0.5 ? "before" : "after";
  }
  function headerTarget(element, x) {
    const header = element?.closest("[data-ssh-header]");
    if (!header || element.closest("[data-catalog-tab]")) return null;
    const tab = element.closest("[data-tab-slot]");
    if (tab) return { id: tab.dataset.tabSlot, type: dropType(tab, x) };
    if (element.closest("button")) return null;
    const tabs = [...header.querySelectorAll("[data-tab-slot]")];
    const afterGap = tabs.find((t) => {
      const r = t.getBoundingClientRect();
      return x <= r.left && r.left - x <= 6;
    });
    return afterGap
      ? { id: afterGap.dataset.tabSlot, type: "before" }
      : { type: "detach" };
  }
  function tabHeaderTarget(element, x) {
    const target = headerTarget(element, x);
    if (!target) return null;
    if (target.type !== "detach") return target;
    const last = tabs[tabs.length - 1];
    return last ? { id: last.id, type: "after" } : null;
  }
  function touchDrag(id, pane = false) {
    function hit(event) {
      const element = document.elementFromPoint(event.clientX, event.clientY);
      const section = element?.closest("[data-ssh-pane]");
      if (section && group && (pane ? section.dataset.sshPane !== id : group.id !== id))
        return paneTarget(section, event.clientX, event.clientY);
      if (pane) return headerTarget(element, event.clientX);
      if (element?.closest("[data-ssh-header]"))
        return tabHeaderTarget(element, event.clientX);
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
              ? dropPane(old, id, target)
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
  const panelOwners = new Map(layout.groups.filter(g => ownerSessions.has(g.panelOwner)).map(g => [g.id, g.panelOwner]));
  const panelGuests = new Map();
  const projected = new Map();
  const shownIds = new Set(group?.split ? group.ids : [group?.focus]);
  for (const id of shownIds) {
    const owner = byId.get(id);
    if (!active || !owner?.files?.open || !owner.files.shell || !shellSlots[id]) continue;
    const guest = sessions.find(s => (s.workspaceId || s.id) === owner.files.shell && s.hostId === owner.hostId);
    if (!guest || (panelOwners.has(guest.id) && panelOwners.get(guest.id) !== (owner.workspaceId || id)) || guest.recovering || guest.revoked || shownIds.has(guest.id) || projected.has(guest.id)) continue;
    panelGuests.set(id, guest.id);
    projected.set(guest.id, shellSlots[id]);
  }
  const split = active && group?.split && group.ids.length > 1;
  const broadcasting = split && broadcastGroup === group.id;
  const visibleShell = pane => panelGuests.get(pane) || pane;
  function toggleBroadcast(source, toggle = true) {
    if (!split || !group.ids.some(pane => visibleShell(pane) === source)) return false;
    if (toggle) setBroadcastGroup(current => current === group.id ? null : group.id);
    return true;
  }
  function broadcastInput(source, bytes) {
    if (!broadcasting) return;
    const members = group.ids.map(visibleShell);
    if (!members.includes(source)) return;
    for (const target of members) {
      if (target !== source && !byId.get(target)?.revoked)
        terminalActions.current.get(target)?.sendInput(bytes);
    }
  }
  const focusedShell = visibleShell(group?.focus);
  const menuShell = panelGuests.get(menuGroup?.focus) || menuGroup?.focus;
  const geometry = group?.split ? paneGeometry(group) : null;
  function resizeDivider(divider, ratio) {
    patchGroup(g => {
      const tiles = paneLayout(g);
      if (tiles[divider.index]?.axis !== divider.axis) return g;
      tiles[divider.index] = { axis: divider.axis, ratio: Math.max(0.05, Math.min(0.95, ratio)) };
      return { ...g, tiles };
    });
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
  const tabSurface = (active) =>
    active
      ? "border-border bg-control font-medium text-foreground shadow-sm"
      : "border-transparent bg-surface text-muted-foreground hover:bg-accent hover:text-foreground";
  if (!ready && !error) return <Loading />;
  return (
    <section
      aria-label="Terminals"
      className="relative flex h-full min-h-0 min-w-0 overflow-hidden"
    >
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        {syncError && <div role="status" className="shrink-0 px-4 py-2 text-xs text-amber-500">{syncError}</div>}
        <div
          data-ssh-header
          className="flex items-center gap-1 border-b border-border bg-background px-1"
          onDragOver={(e) => {
            if (e.defaultPrevented) return;
            const pane = e.dataTransfer.types.includes("application/x-porthub-pane");
            const tab = e.dataTransfer.types.includes("application/x-porthub-tab");
            if (!pane && !tab) return;
            const target = pane ? headerTarget(e.target, e.clientX) : tabHeaderTarget(e.target, e.clientX);
            if (target) {
              e.preventDefault();
              setDrop(target);
            }
          }}
          onDrop={(e) => {
            const source = e.dataTransfer.getData("application/x-porthub-tab");
            if (source) {
              const target = tabHeaderTarget(e.target, e.clientX);
              if (target) {
                e.preventDefault();
                setLayout(old => moveGroup(old, source, target.id, target.type));
              }
              setDrop(null);
              return;
            }
            const id = e.dataTransfer.getData("application/x-porthub-pane");
            if (!id) return;
            const target = headerTarget(e.target, e.clientX);
            if (target) {
              e.preventDefault();
              setLayout((old) => dropPane(old, id, target));
            }
            setDrop(null);
          }}
          onDragLeave={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget)) setDrop(null);
          }}
        >
          <div
            ref={tabstrip}
            role="tablist"
            aria-label="Terminal workspaces"
            className="no-scrollbar flex w-max min-w-0 items-center gap-1 overflow-x-auto scroll-pl-11 py-0.5 sm:scroll-pl-28"
          >
            <button
              role="tab"
              data-catalog-tab
              aria-label="All Hosts"
              title="All Hosts"
              aria-selected={!group}
              onClick={() =>
                setLayout((old) => ({ ...old, active: "catalog" }))
              }
              onKeyDown={(e) => {
                if (e.key === "ArrowRight" && tabs.length) {
                  e.preventDefault();
                  activateTab(tabs[0]);
                  tabstrip.current
                    ?.querySelectorAll('[role="tab"]')[1]
                    ?.focus();
                }
              }}
              className={`inline-flex h-10 shrink-0 items-center justify-center gap-1.5 rounded-lg border text-sm sticky left-0 z-10 sm:h-8 ${tabs.length ? "w-10 sm:w-auto sm:px-2" : "px-2"} ${tabSurface(!group)}`}
            >
              <IconServer
                size={16}
                className={
                  !group
                    ? "text-blue-600 dark:text-blue-400"
                    : "text-muted-foreground"
                }
              />{" "}
              <span className={tabs.length ? "hidden sm:inline" : undefined}>All Hosts</span>
            </button>
            {tabs.map((g) => (
              <div
                key={g.id}
                data-tab-slot={g.id}
                className={`relative flex h-10 w-40 max-w-40 basis-40 shrink items-center rounded-lg border sm:h-8 ${g === group ? "min-w-[8.5rem]" : "min-w-24 sm:min-w-[8.5rem]"} ${tabSurface(g === group)}`}
              >
                {drop?.id === g.id && ["before", "after"].includes(drop.type) && (
                  <span
                    data-tab-insertion={drop.type}
                    aria-hidden="true"
                    className={`pointer-events-none absolute inset-y-1 z-20 w-[3px] rounded-full bg-primary dark:bg-blue-400 ${drop.type === "before" ? "-left-[2px]" : "-right-[2px]"}`}
                  />
                )}
                <button
                  data-ssh-group={g.id}
                  role="tab"
                  aria-selected={g === group}
                  aria-busy={isConnecting(g.focus) || undefined}
                  draggable
                  aria-keyshortcuts="Shift+F10"
                  aria-haspopup="menu"
                  onContextMenu={(e) => {
                    e.preventDefault();
                    cancelHold();
                    setMenu({
                      id: g.id,
                      x: e.clientX,
                      y: e.clientY,
                      trigger: e.currentTarget,
                    });
                  }}
                  onPointerDown={(e) => {
                    if (e.pointerType !== "touch") return;
                    cancelHold();
                    suppressTabClick.current = null;
                    tabTouch.current = { id: g.id, x: e.clientX, y: e.clientY, dragging: false };
                    e.currentTarget.setPointerCapture(e.pointerId);
                    const {
                      clientX: x,
                      clientY: y,
                      currentTarget: trigger,
                    } = e;
                    hold.current = {
                      x,
                      y,
                      timer: setTimeout(() => {
                        setMenu({ id: g.id, x, y, trigger });
                        hold.current = null;
                      }, 450),
                    };
                  }}
                  onPointerMove={(e) => {
                    const touch = tabTouch.current;
                    if (e.pointerType === "touch" && touch?.id === g.id) {
                      const dx = Math.abs(e.clientX - touch.x), dy = Math.abs(e.clientY - touch.y);
                      if (touch.dragging || (dy > 8 && dy > dx)) {
                        touch.dragging = true;
                        cancelHold();
                        dismissMenu();
                        touchDrag(g.id).onPointerMove(e);
                        return;
                      }
                    }
                    if (
                      hold.current &&
                      Math.hypot(
                        e.clientX - hold.current.x,
                        e.clientY - hold.current.y,
                      ) > 8
                    )
                      cancelHold();
                  }}
                  onPointerUp={(e) => {
                    cancelHold();
                    if (tabTouch.current?.id === g.id && tabTouch.current.dragging) {
                      suppressTabClick.current = g.id;
                      touchDrag(g.id).onPointerUp(e);
                    }
                    tabTouch.current = null;
                  }}
                  onPointerCancel={() => {
                    cancelHold();
                    tabTouch.current = null;
                    setDrop(null);
                  }}
                  onKeyDown={(e) => {
                    if (
                      e.key === "ContextMenu" ||
                      (e.shiftKey && e.key === "F10")
                    ) {
                      e.preventDefault();
                      const rect = e.currentTarget.getBoundingClientRect();
                      setMenu({
                        id: g.id,
                        x: rect.left,
                        y: rect.bottom,
                        trigger: e.currentTarget,
                      });
                      return;
                    }
                    if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
                    const delta = e.key === "ArrowLeft" ? -1 : 1,
                      neighbor =
                        tabs[tabs.indexOf(g) + delta];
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
                      activateTab(neighbor);
                      tabstrip.current
                        ?.querySelectorAll('[role="tab"]')
                        [tabs.indexOf(neighbor) + 1]?.focus();
                    }
                  }}
                  title={`${groupTitle(g)} · Alt + Left or Right moves this tab.`}
                  onDragStart={(e) => {
                    cancelHold();
                    dismissMenu();
                    setLayoutDragging(true);
                    draggedGroup.current = g.id;
                    const tab = e.currentTarget.closest("[data-tab-slot]");
                    if (tab) {
                      const rect = tab.getBoundingClientRect();
                      dragPreview.current?.remove();
                      const preview = tabDragPreview(tab);
                      dragPreview.current = preview;
                      e.dataTransfer.setDragImage(preview, e.clientX - rect.left, e.clientY - rect.top);
                    }
                    e.dataTransfer.setData("application/x-porthub-tab", g.id);
                    e.dataTransfer.effectAllowed = "move";
                  }}
                  onDragEnd={() => {
                    setLayoutDragging(false);
                    draggedGroup.current = null;
                    dragPreview.current?.remove();
                    dragPreview.current = null;
                    setDrop(null);
                  }}
                  onDragOver={(e) => {
                    if (
                      e.dataTransfer.types.includes("application/x-porthub-tab")
                    ) {
                      e.preventDefault();
                      setDrop({
                        id: g.id,
                        type: dropType(e.currentTarget.closest("[data-tab-slot]"), e.clientX),
                      });
                    }
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    const source = e.dataTransfer.getData(
                      "application/x-porthub-tab",
                    );
                    if (!source) return;
                    e.stopPropagation();
                    const position = dropType(e.currentTarget.closest("[data-tab-slot]"), e.clientX);
                    setLayout((old) => moveGroup(old, source, g.id, position));
                    setDrop(null);
                  }}
                  onClick={() => {
                    if (suppressTabClick.current === g.id) {
                      suppressTabClick.current = null;
                      return;
                    }
                    if (!menu) activateTab(g);
                  }}
                  className={`inline-flex h-full min-w-0 flex-1 touch-pan-x items-center rounded-md px-1.5 text-sm ${drop?.id === g.id && drop.type === "merge" ? "ring-1 ring-inset ring-primary" : ""}`}
                >
                  <span className="flex min-w-0 flex-1 items-center gap-1.5">
                    <span className="min-w-0 truncate text-left">
                      {groupTitle(g)}
                    </span>
                    {isConnecting(g.focus) && <ConnectionSpinner />}
                  </span>
                </button>
                {active && g === group && !byId.get(g.focus)?.recovering && (
                  <ShareTerminal
                    key={g.focus}
                    id={g.focus}
                    name={title(g.focus)}
                    open={sharingId === g.focus}
                    menuOpen={menu?.id === g.id}
                    onClose={() => setSharingId(null)}
                    onMenu={(event) => {
                      const trigger = event.currentTarget;
                      const rect = trigger.getBoundingClientRect();
                      setMenu({ id: g.id, x: rect.left, y: rect.bottom, trigger });
                    }}
                  />
                )}
                {g.ids.length === 1 && (
                  <button
                    type="button"
                    aria-label={`Close ${title(g.ids[0])} session`}
                    onClick={() => requestClose(g.ids[0])}
                    className="group/close order-first inline-flex h-10 w-9 shrink-0 items-center justify-center bg-transparent text-muted-foreground hover:text-foreground sm:h-8 sm:w-7"
                  >
                    <span className="inline-flex h-6 w-6 items-center justify-center rounded-md group-hover/close:bg-accent group-focus-visible/close:bg-accent">
                      <IconX size={14} />
                    </span>
                  </button>
                )}
              </div>
            ))}
          </div>
          {group && connectingHost && activeConnection.current?.missingId === null && (
            <div className="inline-flex h-10 min-w-0 max-w-40 items-center gap-1 rounded-md bg-surface px-1 text-sm sm:h-8">
              <IconButton label={`Cancel connection to ${hostNames.get(connectingHost)}`} onClick={cancelConnection}>
                <IconX size={14} />
              </IconButton>
              <span className="truncate">{hostNames.get(connectingHost)}</span>
              <span className="mr-2 inline-flex"><ConnectionSpinner /></span>
            </div>
          )}
          <Button
            size="sm"
            variant="ghost"
            aria-label="New terminal"
            className="h-11 w-11 shrink-0 px-0 sm:h-8 sm:w-8 md:h-8 [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11"
            disabled={!ready}
            onClick={openChooser}
          >
            <IconPlus size={18} />
          </Button>
          {active && group && !keyboardRecording && (
            <TerminalDictation shell={focusedShell} actions={terminalActions}
              ready={streamPhases[focusedShell] === "ready" && !byId.get(focusedShell)?.revoked}
              onError={setError} />
          )}
        </div>
        {group && error && errorNotice}
        {!group && (
          <HostCatalog
            active={active}
            hosts={hosts}
            recent={recent}
            setHosts={setHosts}
            machines={machineById}
            setMachines={setMachines}
            folderId={folderId}
            setFolderId={setFolderId}
            machineGroups={machineGroups}
            setupMachine={(machine) => chooseHost(suggestedHost(machine))}
            folders={folders}
            setFolders={setFolders}
            filteredHosts={filteredHosts}
            ready={ready}
            connectingHost={connectingHost}
            pendingLabel={pendingLabel}
            cancelConnection={cancelConnection}
            connect={connect}
            edit={setSettings}
            openChooser={openChooser}
            openSettings={() => setThemeSettings(true)}
            query={query}
            setQuery={setQuery}
            error={error}
            reportError={setError}
            errorNotice={errorNotice}
          />
        )}
        <>
          {group && group.ids.length > 1 && (
            <div
              className="flex shrink-0 gap-1 overflow-x-auto bg-background dark:bg-black px-2 py-1 sm:hidden"
              aria-label="Workspace panes"
            >
              {group.ids.map((id) => (
                <button
                  type="button"
                  key={id}
                  aria-pressed={group.focus === id}
                  onClick={() => patchGroup((g) => ({ ...g, focus: id }))}
                  className={`flex h-9 shrink-0 items-center gap-1.5 rounded-md px-2.5 text-xs ${group.focus === id ? "bg-zinc-800 text-white" : "text-zinc-400"}`}
                >
                  <IconTerminal2 size={14} />
                  {group.sessionTitles?.[id] || title(id)}
                </button>
              ))}
            </div>
          )}
          <div
            className={`${group ? "flex" : "hidden"} min-h-0 min-w-0 flex-1 overflow-hidden bg-background dark:bg-black ${group?.split && group.ids.length > 1 ? "p-1.5" : ""}`}
          >
          <div ref={area} className={`relative flex min-h-0 min-w-0 flex-1 ${layoutDragging ? "[&_iframe]:pointer-events-none" : ""}`}>
            {geometry?.dividers.map(divider => {
              const row = divider.axis === "row";
              return (
                <div key={divider.index} role="separator" tabIndex={0}
                  aria-orientation={row ? "vertical" : "horizontal"}
                  aria-label={`Resize ${title(divider.second)}`}
                  className={`absolute z-10 hidden touch-none hover:bg-zinc-700 sm:block ${row ? "w-1.5 -translate-x-1/2 cursor-col-resize" : "h-1.5 -translate-y-1/2 cursor-row-resize"}`}
                  style={row
                    ? { left: divider.at + "%", top: divider.top + "%", height: (divider.bottom - divider.top) + "%" }
                    : { top: divider.at + "%", left: divider.left + "%", width: (divider.right - divider.left) + "%" }}
                  onPointerDown={event => {
                    const span = row ? area.current.clientWidth : area.current.clientHeight;
                    resize.current = { start: row ? event.clientX : event.clientY, ratio: divider.ratio,
                      length: Math.max(1, span * divider.length / 100) };
                    event.currentTarget.setPointerCapture(event.pointerId);
                  }}
                  onPointerMove={event => {
                    if (!resize.current || !event.currentTarget.hasPointerCapture(event.pointerId)) return;
                    const { start, ratio, length } = resize.current;
                    resizeDivider(divider, ratio + ((row ? event.clientX : event.clientY) - start) / length);
                  }}
                  onLostPointerCapture={() => { resize.current = null; }}
                  onKeyDown={event => {
                    const keys = row ? ["ArrowLeft", "ArrowRight"] : ["ArrowUp", "ArrowDown"];
                    if (!keys.includes(event.key)) return;
                    event.preventDefault();
                    resizeDivider(divider, divider.ratio + (event.key === keys[0] ? -0.05 : 0.05));
                  }}
                />
              );
            })}
            {layout.groups.flatMap((ownerGroup) =>
              ownerGroup.ids.map(id => {
                const shown = group?.id === ownerGroup.id && (ownerGroup.split || ownerGroup.focus === id);
                const session = byId.get(id);
                const currentShell = panelGuests.get(id) || id;
                const shells = shown && session?.files?.open ? sessions.filter(s => s.hostId === session.hostId &&
                  !s.recovering && !s.revoked && (s.id === id || panelOwners.get(s.id) === (session.workspaceId || id) || s.id === currentShell))
                  .map(s => ({id: s.id, label: layout.groups.find(g => g.ids.includes(s.id))?.sessionTitles?.[s.id] || title(s.id),
                    active: s.id === currentShell, description: s.id === currentShell ? "Current" : ""})) : [];
                const rect = shown && geometry?.panes.get(id);
                const paneName = ownerGroup.sessionTitles?.[id] || title(id);
                const inset = percent => percent <= 0 ? "0px" : `calc(${percent}% + 3px)`;
                return (
                    <section key={id}
                      aria-label={paneName + " terminal"}
                      data-ssh-pane={id}
                      data-stream-state={streamPhases[id]}
                      onFocusCapture={event => {
                        if (event.target.matches(".xterm-helper-textarea") && shown &&
                            event.target.closest("[data-ssh-pane]") === event.currentTarget && ownerGroup.focus !== id)
                          patchGroup(g => ({ ...g, focus: id }));
                      }}
                      onPointerDown={event => {
                        if (event.target.closest("[data-ssh-pane]") === event.currentTarget && ownerGroup.id === group?.id && ownerGroup.focus !== id)
                          patchGroup((g) => ({ ...g, focus: id }));
                      }}
                      onDragOver={(event) => {
                        const types = event.dataTransfer.types;
                        const canDock = (types.includes("application/x-porthub-tab") && draggedGroup.current !== ownerGroup.id) ||
                          (types.includes("application/x-porthub-pane") && draggedPane.current !== id);
                        if (!canDock) return;
                        event.preventDefault();
                        setDrop(
                          paneTarget(
                            event.currentTarget,
                            event.clientX,
                            event.clientY,
                          ),
                        );
                      }}
                      onDragLeave={(event) => {
                        if (!event.currentTarget.contains(event.relatedTarget))
                          setDrop(null);
                      }}
                      onDrop={(event) => {
                        const source = event.dataTransfer.getData("application/x-porthub-tab");
                        const pane = event.dataTransfer.getData("application/x-porthub-pane");
                        if (!source && !pane) return;
                        event.preventDefault();
                        event.stopPropagation();
                        setLayoutDragging(false);
                        const target = paneTarget(event.currentTarget, event.clientX, event.clientY);
                        setLayout(old => pane ? dropPane(old, pane, target) :
                          moveGroup(old, source, target.id, target.type, target.paneId, target.side));
                        setDrop(null);
                      }}
                      className={`relative ${!shown ? "hidden" : ownerGroup.focus === id ? "flex" : "hidden sm:flex"} min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-background dark:bg-black ${ownerGroup.split && ownerGroup.ids.length > 1 ? `rounded-lg border ${ownerGroup.focus === id ? "border-zinc-600" : broadcasting && shown && streamPhases[currentShell] === "ready" ? "border-dotted border-zinc-500" : "border-zinc-800"} sm:absolute sm:left-[var(--pane-left)] sm:right-[var(--pane-right)] sm:top-[var(--pane-top)] sm:bottom-[var(--pane-bottom)]` : ""}`}
                      style={rect ? { "--pane-left": inset(rect.left), "--pane-right": inset(100 - rect.right),
                        "--pane-top": inset(rect.top), "--pane-bottom": inset(100 - rect.bottom) } : undefined}
                    >
                      {ownerGroup.ids.length > 1 && (
                        <div className="group/font flex h-7 shrink-0 items-center gap-1 px-2 text-xs text-zinc-300">
                          <span
                            draggable
                            aria-label={`Drag ${paneName} pane`}
                            title="Drag to a pane edge to split, or to the tab bar to detach"
                            {...touchDrag(id, true)}
                            onDragStart={(e) => {
                              setLayoutDragging(true);
                              draggedPane.current = id;
                              e.dataTransfer.setData(
                                "application/x-porthub-pane",
                                id,
                              );
                              e.dataTransfer.effectAllowed = "move";
                            }}
                            onDragEnd={() => { setLayoutDragging(false); draggedPane.current = null; setDrop(null); }}
                            className="flex h-full min-w-0 flex-1 cursor-grab touch-none items-center gap-2"
                          >
                            <IconGripVertical size={16} className="shrink-0" />
                            <span className="min-w-0 flex-1 truncate">
                              {paneName}{" "}
                              <small className="text-zinc-500">
                                ssh {byId.get(id)?.username}
                              </small>
                            </span>
                          </span>
                          <div className={`flex shrink-0 ${revealHeaderActions}`}>
                            {ownerGroup.split && (
                              <IconButton label="Broadcast input" aria-pressed={Boolean(broadcasting && shown)}
                                title={`Broadcast input (${/Mac|iPhone|iPad/.test(navigator.platform) ? "⌘B" : "Ctrl+Shift+B"})`}
                                className="h-7 w-7 aria-pressed:bg-control aria-pressed:text-blue-400 md:h-7 md:w-7"
                                onClick={() => {
                                  toggleBroadcast(currentShell);
                                  terminalActions.current.get(currentShell)?.focus();
                                }}>
                                <IconHierarchy2 size={15} />
                              </IconButton>
                            )}
                            <IconButton label={`Rename ${paneName} pane`} className="h-7 w-7 md:h-7 md:w-7"
                              onClick={() => setRename({ id: ownerGroup.id, paneId: id, value: paneName })}>
                              <IconPencil size={15} />
                            </IconButton>
                            <IconButton label={`Move ${paneName} to separate tab`} className="h-7 w-7 md:h-7 md:w-7"
                              onClick={() => setLayout(old => detach(old, id))}>
                              <IconArrowBarToRight size={15} />
                            </IconButton>
                            <IconButton label={`Close ${paneName} session`} className="h-7 w-7 md:h-7 md:w-7"
                              onClick={() => requestClose(id)}>
                              <IconX size={15} />
                            </IconButton>
                          </div>
                        </div>
                      )}
                      {byId.get(id)?.recovering ? (
                        <div className="flex flex-1 flex-wrap items-center justify-center gap-2 self-center p-4 text-sm text-muted-foreground">
                          <span role="status">
                            {byId.get(id).recoveryError ||
                              "Reopening SSH session…"}
                          </span>
                          {byId.get(id).retryScheduled ? (
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() =>
                                pauseRecovery(id, "Reconnection paused.")
                              }
                            >
                              Cancel
                            </Button>
                          ) : byId.get(id).recoveryError ? (
                            <>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={Boolean(connectingHost)}
                                onClick={() => onMissing(id)}
                              >
                                Reconnect
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={() =>
                                  setSettings(
                                    hosts.find(
                                      (h) => h.id === byId.get(id).hostId,
                                    ),
                                  )
                                }
                              >
                                Edit host
                              </Button>
                            </>
                          ) : (
                            activeConnection.current?.missingId === id && (
                              <Button
                                size="sm"
                                variant="ghost"
                                onClick={cancelConnection}
                              >
                                Cancel
                              </Button>
                            )
                          )}
                        </div>
                      ) : (
                        <SessionPane
                          id={id}
                          files={byId.get(id)?.files}
                          onFilesChange={update => changeFiles(id, update)}
                          fontSize={terminalFontSize(byId.get(id)?.fontSize)}
                          colorScheme={colorScheme}
                          colors={
                            terminalTheme(
                              hostThemes.get(byId.get(id)?.hostId) ??
                                preferences?.terminal_theme,
                              colorScheme,
                            ).colors
                          }
                          registerSlot={registerSlot} projectedSlot={projected.get(id)} showingGuest={panelGuests.has(id)}
                          paneVisible={active && shown} visible={(active && shown && !panelGuests.has(id)) || projected.has(id)}
                          shells={shells}
                          onNewShell={() => {
                            const target = hosts.find(h => h.id === session?.hostId);
                            if (shown && target) connect(target, newRequestId(), undefined, null, id);
                          }}
                          onSelectShell={value => {
                            if (shells.some(s => s.id === value)) changeFiles(id, {shell: value === id ? null : byId.get(value)?.workspaceId || value});
                          }}
                          autoFocus={visibleShell(group?.focus) === id && (shown || projected.has(id))}
                          onBroadcastInput={broadcastInput}
                          onToggleBroadcast={toggleBroadcast}
                          onEnd={sessionEnded}
                          onMissing={onMissing}
                          onRevoked={onRevoked}
                          onStreamState={streamState}
                          terminalActions={terminalActions}
                        >
                          {fontControls(id)}
                        </SessionPane>
                      )}
                      {drop?.paneId === id && (
                        <div
                          aria-hidden
                          data-drop-side={drop.side}
                          className={`pointer-events-none absolute z-10 rounded-md bg-emerald-500/30 ${{ top: "inset-x-0 top-0 h-1/2", bottom: "inset-x-0 bottom-0 h-1/2", left: "inset-y-0 left-0 w-1/2", right: "inset-y-0 right-0 w-1/2" }[drop.side]}`}
                        />
                      )}
                    </section>
                );
              }),
            )}
          </div>
          </div>
        </>
      </div>
      {active && themeSettings && (
        <ThemeSettings
          preferences={preferences}
          onClose={() => setThemeSettings(false)}
        />
      )}
      {active && menu && menuGroup && (
        <TabActions
          menu={menu}
          group={menuGroup}
          shellId={menuShell}
          mobileFontControls={fontControls(menuShell, true)}
          canDuplicate={Boolean(duplicateHost) && !connectingHost}
          canShare={Boolean(byId.get(menuGroup.focus)) && !byId.get(menuGroup.focus)?.recovering}
          onShare={() => {
            setLayout((old) => ({ ...old, active: menuGroup.id }));
            setSharingId(menuShell);
          }}
          editorOpen={Boolean(byId.get(menuGroup.focus)?.files?.open)}
          onEditorCommand={command => {
            setLayout(old => ({...old, active: menuGroup.id}));
            terminalActions.current.get(menuGroup.focus)?.editorCommand(command);
          }}
          onFiles={terminalActions.current.has(menuGroup.focus) ? () => {
            setLayout(old => ({ ...old, active: menuGroup.id }));
            changeFiles(menuGroup.focus, {open: !byId.get(menuGroup.focus)?.files?.open});
          } : undefined}
          onUploadImage={terminalActions.current.has(menuShell) ? () => {
            setLayout(old => ({ ...old, active: menuGroup.id }));
            terminalActions.current.get(menuShell)?.chooseImage();
          } : null}
          onTmux={terminalActions.current.has(menuShell)
            ? key => {
              setLayout(old => ({ ...old, active: menuGroup.id }));
              terminalActions.current.get(menuShell)?.sendTmuxKey(key);
            }
            : null}
          onDismiss={dismissMenu}
          onRename={() => startRename(menuGroup)}
          onDuplicate={() => connect(duplicateHost)}
          onNext={() =>
            setLayout((old) => ({
              ...old,
              active: menuGroup.id,
              groups: old.groups.map((g) =>
                g.id === menuGroup.id
                  ? {
                      ...g,
                      focus: g.ids[(g.ids.indexOf(g.focus) + 1) % g.ids.length],
                    }
                  : g,
              ),
            }))
          }
          onSplit={() =>
            setLayout((old) => ({
              ...old,
              active: menuGroup.id,
              groups: old.groups.map((g) =>
                g.id === menuGroup.id ? { ...g, split: !g.split } : g,
              ),
            }))
          }
          onClose={() => requestClose(menuGroup.focus)}
        />
      )}
      {choosing && (
        <Dialog
          opened={active}
          title="Add host"
          onClose={() => setChoosing(false)}
          closeButtonProps={{ "aria-label": "Close host picker" }}
        >
          <HostSearch
            name="Search registered machines"
            value={machineQuery}
            role="combobox"
            aria-expanded="true"
            aria-controls="ssh-machine-options"
            aria-activedescendant={
              selectedMachine ? "ssh-choice-" + selectedMachine.id : undefined
            }
            onKeyDown={pickerKey}
            onChange={(value) => {
              setMachineQuery(value);
              highlightMachine(null);
            }}
            autoFocus
          />
          <h2 className="mb-1 mt-4 text-xs font-medium text-muted-foreground">
            Registered machines
          </h2>
          <ul
            role="listbox"
            aria-label="Registered machines"
            id="ssh-machine-options"
            className="max-h-64 overflow-y-auto"
          >
            {filteredMachines.map((machine) => {
              const profile = suggestedHost(machine);
              return (
                <li key={machine.id} role="presentation">
                  <button
                    type="button"
                    role="option"
                    id={"ssh-choice-" + machine.id}
                    aria-selected={selectedMachine?.id === machine.id}
                    tabIndex={-1}
                    aria-label={profile.name}
                    onMouseDown={(event) => event.preventDefault()}
                    onClick={() => activateMachine(machine)}
                    className="flex w-full min-w-0 items-center gap-3 rounded-md px-2 py-2 text-left hover:bg-accent aria-selected:bg-accent"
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
          {pickerStatus === "error" && (
            <div
              role="alert"
              className="flex items-center gap-2 py-2 text-sm text-muted-foreground"
            >
              <span>Could not refresh registered machines.</span>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setPickerStatus("loading");
                  retryPicker((n) => n + 1);
                }}
              >
                Retry
              </Button>
            </div>
          )}
          {pickerStatus === "loading" && !filteredMachines.length && (
            <p role="status" className="py-2 text-sm text-muted-foreground">
              Refreshing registered machines…
            </p>
          )}
          {pickerStatus === "ready" && !filteredMachines.length && (
            <p role="status" className="py-2 text-sm text-muted-foreground">
              {machineQuery
                ? "No matching registered machines."
                : "No registered machines."}
            </p>
          )}
        </Dialog>
      )}
      {settings && (
        <SshHostEditor
          opened={active}
          onClose={() => setSettings(null)}
          preferences={preferences}
          onCredentialsForgotten={(profile) => {
            setHosts((all) =>
              all.map((host) => (host.id === profile.id ? profile : host)),
            );
            setSettings(profile);
          }}
          onThemeChange={(hostId, terminalTheme) =>
            setHosts((all) =>
              all.map((h) => (h.id === hostId ? { ...h, terminalTheme } : h)),
            )
          }
          profile={settings}
          hosts={hosts}
          machines={machines}
          onSaved={async (host) => {
            if (!settings.id && host.groupId !== folderId && folders.some((f) => f.id === folderId)) {
              try {
                await axios.patch(
                  "/api/ssh-hosts/" + encodeURIComponent(host.id) + "/group",
                  { groupId: folderId },
                );
                host = { ...host, groupId: folderId };
              } catch (err) {
                setFolderId(null);
                setError(
                  errorText(
                    err,
                    "The host was saved in All Hosts. It could not be added to the group.",
                  ),
                );
              }
            }
            setHosts((old) => [...old.filter((h) => h.id !== host.id), host]);
            setSettings(null);
          }}
          onRemoved={(id) => {
            setHosts((old) => old.filter((h) => h.id !== id));
            setSettings(null);
          }}
        />
      )}
      {rename && (
        <Dialog
          opened={active}
          title={rename.paneId ? "Rename pane" : rename.workspace ? "Rename workspace" : "Rename tab"}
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
            <div className="flex justify-end gap-2">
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
          opened={active}
          title="Verify SSH host key"
          onClose={cancelTrust}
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
                connect(
                  challenge.target,
                  challenge.requestId,
                  challenge,
                  challenge.missingId,
                  challenge.panelId,
                )
              }
            >
              Trust and connect
            </Button>
            <Button variant="ghost" onClick={cancelTrust}>
              Cancel
            </Button>
          </div>
        </Dialog>
      )}
      {ending && (
        <Dialog
          opened={active}
          title="Close terminal session?"
          onKeyDownCapture={(event) => {
            if (
              event.key !== "Enter" ||
              event.nativeEvent.isComposing ||
              event.altKey ||
              event.ctrlKey ||
              event.metaKey ||
              event.shiftKey
            )
              return;
            event.preventDefault();
            event.stopPropagation();
            if (!closing && !event.repeat) closeSession();
          }}
          size="sm"
          onClose={() => {
            if (!closing) setEnding(null);
          }}
          closeButtonProps={{ disabled: closing }}
          closeOnEscape={!closing}
          closeOnClickOutside={!closing}
        >
          <p className="text-sm text-muted-foreground">
            This ends the shell on{" "}
            <strong className="font-medium text-foreground">
              {title(ending)}
            </strong>
            .
          </p>
          {closeError && (
            <p
              role="alert"
              className="mt-3 text-sm text-red-700 dark:text-red-300"
            >
              {closeError}
            </p>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <Button
              data-autofocus
              size="sm"
              variant="secondary"
              disabled={closing}
              onClick={() => setEnding(null)}
            >
              Keep open
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={closing}
              onClick={closeSession}
            >
              {closing ? "Ending…" : "End session"}
            </Button>
          </div>
        </Dialog>
      )}
    </section>
  );
}
