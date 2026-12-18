import useTrafficPage from "@/shared/hooks/useTrafficPage";
import useInventoryPage from "@/shared/hooks/useInventoryPage";
import useBackgroundRefresh from "@/shared/hooks/useBackgroundRefresh";
import InventorySelect from "@/components/ui/inventory-select";
import { portDraftChanges } from "@/shared/utils/port-draft-changes.mjs";
import { mapConnectionToForwardingConfig } from "@/shared/utils/connection-draft.mjs";
import { useWorkspaceState } from "@/shared/contexts/workspaceCache";
import ResultsPagination from "@/components/ui/results-pagination";
import { normalizeTrafficSamples, trafficSummary } from "@/shared/utils/traffic.mjs";
import { compareInventoryEntries, INVENTORY_SORT_OPTIONS, isTrafficSort } from "@/shared/utils/inventory-sort.mjs";
import { preserveNewerClientVersion } from "@/shared/utils/client-version.mjs";
import { useCallback, useContext, useEffect, useMemo, useState } from "react";
import axios from "axios";
import { useRouter } from "next/router";
import { Button as WorkspaceButton } from "@/components/ui/button";
import dayjs from "dayjs";
import relativeTime from "dayjs/plugin/relativeTime";
import utc from "dayjs/plugin/utc";
import {
  Button,
  Menu,
  SegmentedControl,
  useMantineColorScheme,
} from "@mantine/core";
import {
  IconChevronDown,
  IconPlus,
  IconSettings,
} from "@tabler/icons-react";
import HostItem from "./components/Host/HostItem";
import { VirtualHostDetails } from "./components/Host/VirtualHosts";
import HostConfigPopup from "./components/Host/HostConfigPopup";
import MachineCreateModal from "./components/Host/MachineCreateModal";
import MachineGroupsModal from "./components/MachineGroupsModal";
import useCreateFromUrl from "@/shared/hooks/useCreateFromUrl";
import useToast from "@/shared/hooks/useToast";
import { SocketContext } from "@/shared/contexts/socket";
import apiRoutes from "@/shared/routes/apiRoutes";
import socketRoutes from "@/shared/routes/socketRoutes";
import { PageHeader, SearchField } from "@/components/ui/workspace";
import { searchScore } from "@/shared/utils/search.mjs";
import SearchSelect from "@/components/ui/search-select";
import InventoryToolbar from "@/components/ui/inventory-toolbar";
import { Table, TableHeader, TableHead, TableRow, TableBody } from "@/components/ui/table";
import { IconServer, IconCircleCheck, IconPlugConnected, IconFolder } from "@tabler/icons-react";

dayjs.extend(relativeTime);
dayjs.extend(utc);

const parseServerTimestamp = (value) => {
  if (!value) {
    return null;
  }

  if (typeof value === "string") {
    const hasTimezone = /(?:Z|[+-]\d{2}:\d{2})$/.test(value);
    return hasTimezone ? dayjs(value) : dayjs.utc(value);
  }

  return dayjs(value);
};

const formatRelativeFromNow = (parsed) => {
  if (!parsed) {
    return "Never seen";
  }

  const secondsAgo = Math.max(0, dayjs().diff(parsed, "second"));
  if (secondsAgo <= 30) {
    return "Just now";
  }

  const minutesAgo = Math.floor(secondsAgo / 60);
  if (minutesAgo < 60) {
    return minutesAgo <= 1 ? "1 min ago" : `${minutesAgo} min ago`;
  }

  const hoursAgo = Math.floor(minutesAgo / 60);
  if (hoursAgo < 24) {
    return hoursAgo === 1 ? "1 hr ago" : `${hoursAgo} hr ago`;
  }

  const daysAgo = Math.floor(hoursAgo / 24);
  return daysAgo === 1 ? "1 day ago" : `${daysAgo} days ago`;
};

const mergeMachineTrafficSamples = samples => normalizeTrafficSamples(samples, 30);

const normalizeFirewallPolicy = (config) => {
  const allowedIps = Array.isArray(config?.firewall?.allowedIps)
    ? [...config.firewall.allowedIps]
    : Array.isArray(config?.firewall?.allowed_ips)
      ? [...config.firewall.allowed_ips]
      : [];

  const normalizedAllowedIps = [...new Set(
    allowedIps
      .map((value) => String(value || "").trim())
      .filter(Boolean)
  )].sort((left, right) => left.localeCompare(right));

  const isPublic =
    typeof config?.firewall?.isPublic === "boolean"
      ? config.firewall.isPublic
      : typeof config?.firewall?.is_public === "boolean"
        ? config.firewall.is_public
        : normalizedAllowedIps.length === 0;

  return {
    isPublic: isPublic || normalizedAllowedIps.length === 0,
    allowedIps: isPublic ? [] : normalizedAllowedIps,
  };
};

const normalizeForwardingConfig = (config) => ({
  serviceName: (config.serviceName || "").trim(),
  serviceDescription: (config.serviceDescription || "").trim(),
  internalIp:
    (config.internalIp || config.internal_ip || "").trim() || "0.0.0.0",
  internalPort: Number(config.internalPort),
  externalPort: Number(config.externalPort),
  enabled: config.enabled ?? true,
  autoRefreshEnabled: config.autoRefreshEnabled ?? config.auto_refresh_enabled ?? false,
  autoRefreshIntervalMinutes:
    Number(
      config.autoRefreshIntervalMinutes ??
        config.auto_refresh_interval_minutes ??
        60
    ) || 60,
  firewall: normalizeFirewallPolicy(config),
});

const forwardingConfigChanged = (currentConfig, nextConfig) => {
  if (!currentConfig) {
    return true;
  }

  const currentNormalized = normalizeForwardingConfig(currentConfig);
  const nextNormalized = normalizeForwardingConfig(nextConfig);

  return (
    currentNormalized.serviceName !== nextNormalized.serviceName ||
    currentNormalized.serviceDescription !== nextNormalized.serviceDescription ||
    currentNormalized.internalIp !== nextNormalized.internalIp ||
    currentNormalized.internalPort !== nextNormalized.internalPort ||
    currentNormalized.externalPort !== nextNormalized.externalPort ||
    currentNormalized.enabled !== nextNormalized.enabled ||
    currentNormalized.autoRefreshEnabled !== nextNormalized.autoRefreshEnabled ||
    currentNormalized.autoRefreshIntervalMinutes !==
      nextNormalized.autoRefreshIntervalMinutes ||
    currentNormalized.firewall.isPublic !== nextNormalized.firewall.isPublic ||
    JSON.stringify(currentNormalized.firewall.allowedIps) !==
      JSON.stringify(nextNormalized.firewall.allowedIps)
  );
};

const formatLastSeen = (machine) => {
  const parsed = parseServerTimestamp(machine.last_seen_at);
  return formatRelativeFromNow(parsed);
};

const mapMachineToHost = (machine) => ({
  id: machine._id,
  kind: machine.kind,
  via: machine.via,
  targetHealth: machine.target_health,
  name: machine.name || "Untitled machine",
  aliases: machine.aliases || [],
  createdAt: machine.created_at || "",
  hostname: machine.hostname || "",
  clientHostname: machine.client_hostname || "",
  clientOs: machine.client_os || "",
  clientOsId: machine.client_os_id || "",
  clientOsName: machine.client_os_name || "",
  clientArch: machine.client_arch || "",
  clientCountry: machine.client_country || "",
  privateDomains: Array.isArray(machine.private_domains) ? machine.private_domains : [],
  hostnameOverride: machine.hostname_override || "",
  clientSetupPublicBaseUrl: machine.client_setup_public_base_url || "",
  clientSetupRatholeServerAddress:
    machine.client_setup_rathole_server_address || "",
  clientSetupServiceDomain: machine.client_setup_service_domain || "",
  groupIds: Array.isArray(machine.group_ids)
    ? machine.group_ids
    : machine.group_id
      ? [machine.group_id]
      : [],
  enabled: machine.enabled ?? true,
  telegramAlertsExcluded: machine.telegram_alerts_excluded ?? false,
  localIp: machine.target_ip || machine.local_ip || "",
  publicIp: machine.public_ip || "",
  ...(Array.isArray(machine.private_ips) ? { privateIps: machine.private_ips } : machine.private_ip ? { privateIps: [machine.private_ip] } : {}),
  registrationProtected: machine.registration_protected === true,
  deviceBinding: machine.device_binding || "unbound",
  deviceRejectedAt: machine.device_rejected_at,
  connectionStatus:
    machine.connection_status ||
    (machine.enabled === false
      ? "disabled"
      : machine.is_active
        ? "online"
        : "offline"),
  authRequired: machine.auth_required ?? false,
  isActive: machine.is_active ?? false,
  clientVersion: machine.client_version || "",
  latestClientVersion: machine.latest_client_version || "",
  clientUpdateAvailable: machine.client_update_available ?? false,
  clientUpdateRequested: machine.client_update_requested ?? false,
  clientUpdateTargetVersion: machine.client_update_target_version || "",
  numPorts: machine.num_ports ?? 0,
  portsTotal: machine.ports_total ?? machine.num_ports ?? 0,
  defaultPrivateDomain: machine.default_private_domain || (machine.kind === "virtual_host" ? machine.hostname : ""),
  groupLabels: machine.group_labels || [],
  lastSeenAt: machine.last_seen_at || null,
  lastSeen: formatLastSeen(machine),
  forwardingConfigs: [],
});

const mergeMachineIntoHost = (host, machine) => {
  const mappedHost = mapMachineToHost(machine);
  const currentVersionState = preserveNewerClientVersion(host, mappedHost);

  return {
    ...currentVersionState,
    privateIps: mappedHost.privateIps ?? host?.privateIps ?? [],
    numPorts: machine.num_ports ?? host?.numPorts ?? 0,
    portsTotal: machine.ports_total ?? host?.portsTotal ?? 0,
    forwardingConfigs: host?.forwardingConfigs ?? [],
  };
};

const upsertHostWithMachine = (hosts, machine) => {
  const existingHostIndex = hosts.findIndex((host) => host.id === machine._id);

  if (existingHostIndex === -1) {
    return [...hosts, mergeMachineIntoHost(null, machine)];
  }

  return hosts.map((host) =>
    host.id === machine._id ? mergeMachineIntoHost(host, machine) : host
  );
};

const MACHINE_PAGE_SIZE_OPTIONS = [
  { value: "10", label: "10" },
  { value: "25", label: "25" },
  { value: "50", label: "50" },
  { value: "100", label: "100" },
];

const ALL_GROUPS_FILTER = "all";
export default function Home({ onStatsChange, active = true }) {
  const router = useRouter();
  const { colorScheme } = useMantineColorScheme();
  const isDark = colorScheme === "dark";
  const socket = useContext(SocketContext);
  const [hosts, setHosts] = useWorkspaceState("machines.hosts", []);
  const privateMetadata=useInventoryPage("access-summary",{}, {enabled:active});
  const privateAccess=privateMetadata.data?.data;
  const [workspaceSummary] = useWorkspaceState("inventory.summary", null);
  const [selectedHostId, setSelectedHostId] = useState(null);
  const [inventoryRefresh, setInventoryRefresh] = useState(0);
  const refreshPorts = useCallback(() => setInventoryRefresh(value => value + 1), []);
  const [configStartSection, setConfigStartSection] = useState("groups");
  const [isSaving, setIsSaving] = useState(false);
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [isCreatingMachine, setIsCreatingMachine] = useState(false);
  const [pageSize, setPageSize] = useState("25");
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState("name");
  const [groupFilter, setGroupFilter] = useState(ALL_GROUPS_FILTER);
  const [machineGroups, setMachineGroups] = useWorkspaceState("machines.groups", []);
  const [isGroupsModalOpen, setIsGroupsModalOpen] = useState(false);
  const [lastSeenRefreshTick, setLastSeenRefreshTick] = useState(0);
  const [machineTrafficByHostId, setMachineTrafficByHostId] = useWorkspaceState("machines.traffic", {});
  const { success, error } = useToast();
  useCreateFromUrl("machines", () => setIsCreateModalOpen(true), active);
  useEffect(() => {
    if (active && router.isReady) setSelectedHostId(typeof router.query.machine === "string" ? router.query.machine : null);
    if (["online", "offline", "disabled"].includes(router.query.status)) setStatusFilter(String(router.query.status));
  }, [router.query.machine, router.query.status, router.isReady, active]);

  const inventory = useInventoryPage("machines", {
    q: query, page, page_size: Number(pageSize), sort,
    status: statusFilter, group: groupFilter,
  }, { enabled: active });
  const detailInventory = useInventoryPage("machines", { ids: selectedHostId || "", page_size: 1 }, {
    enabled: active && !!selectedHostId && !inventory.rows.some(row => row._id === selectedHostId),
  });
  const visibleIds = inventory.rows.map(row => row._id).sort().join(",");
  const statusInventory = useInventoryPage("status", { ids: visibleIds }, { enabled: active && !!visibleIds, ttl: 15000 });
  useBackgroundRefresh(statusInventory.refresh, { enabled: active && !!visibleIds, preload: false, refreshKey: visibleIds });
  useBackgroundRefresh(inventory.refresh, {
    enabled: active && (isTrafficSort(sort) || ["online", "offline"].includes(statusFilter)),
    interval: isTrafficSort(sort) ? 5000 : 15000,
    refreshKey: `${sort}:${statusFilter}`,
  });
  const refreshInventory=inventory.refresh;
  const refreshDetailInventory=detailInventory.refresh;
  const refreshPresence=statusInventory.refresh;
  const [hasLoadedInventory,setHasLoadedInventory]=useState(false);
  useEffect(()=>{if(inventory.data)setHasLoadedInventory(true);},[inventory.data]);
  const isLoading=inventory.loading && !hasLoadedInventory;
  useEffect(() => {
    if (!inventory.data) return;
    setHosts(previous => {
      const old = new Map(previous.map(host => [host.id, host]));
      const ports = inventory.data.connections || [];
      const rows = inventory.rows.map(machine => ({
        ...mergeMachineIntoHost(old.get(machine._id), machine),
        numPorts: machine.num_ports || 0,
        forwardingConfigs: ports.filter(port => port.machine_id === machine._id).map(mapConnectionToForwardingConfig),
      }));
      const selected = old.get(selectedHostId);
      if (selected && !rows.some(host => host.id === selectedHostId)) rows.push(selected);
      return rows;
    });
  }, [inventory.data, inventory.rows, selectedHostId, setHosts]);
  useEffect(() => {
    const machine = detailInventory.rows.find(row => row._id === selectedHostId);
    if (!machine) return;
    setHosts(previous => [...previous.filter(host => host.id !== machine._id), {
      ...mapMachineToHost(machine),
      numPorts: machine.num_ports || 0,
      forwardingConfigs: (detailInventory.data.connections || []).map(mapConnectionToForwardingConfig),
    }]);
  }, [detailInventory.data, detailInventory.rows, selectedHostId, setHosts]);
  useEffect(() => {
    if (!statusInventory.data) return;
    const states = new Map(statusInventory.rows.map(row => [row._id, row]));
    setHosts(previous => previous.map(host => {
      const row = states.get(host.id);
      return row ? { ...host, enabled: row.enabled, connectionStatus: row.connection_status, via: row.via ?? host.via, targetHealth: row.target_health ?? null,
        isActive: row.is_active, lastSeenAt: row.last_seen_at, lastSeen: formatLastSeen(row),
        clientVersion: row.client_version, clientUpdateAvailable: row.client_update_available,
        latestClientVersion: row.latest_client_version, clientUpdateRequested: row.client_update_requested } : host;
    }));
  }, [statusInventory.data, statusInventory.rows, setHosts]);
  useEffect(() => { if (inventoryRefresh) { refreshInventory(); refreshDetailInventory(); } }, [inventoryRefresh, refreshInventory, refreshDetailInventory]);
  const selectedHost = hosts.find((host) => host.id === selectedHostId) || null;
  const selectedGroupFilterLabel = useMemo(() => {
    if (groupFilter === ALL_GROUPS_FILTER) {
      return "All groups";
    }
    return machineGroups.find((group) => group._id === groupFilter)?.name || "Group";
  }, [groupFilter, machineGroups]);
  const virtualProviderId = selectedHost?.kind === "virtual_host" ? selectedHost.via?.id : null;
  useEffect(() => {
    if (!active || !virtualProviderId || router.query.machine !== selectedHostId) return;
    router.replace({ pathname: router.pathname, query: { ...router.query, machine: virtualProviderId, machineTab: "virtual-hosts" } }, undefined, { shallow: true, scroll: false });
  }, [active, virtualProviderId, selectedHostId, router]);
  const groupLabelById = useMemo(
    () => Object.fromEntries(machineGroups.map((group) => [group._id, group.name])),
    [machineGroups]
  );
  const groupsWithMachineCounts = useMemo(
    () =>
      machineGroups.map((group) => ({
        ...group,
        machineCount: hosts.filter((host) =>
          (host.groupIds || []).includes(group._id)
        ).length,
      })),
    [hosts, machineGroups]
  );

  const numericPageSize = Number(pageSize);
  const totalPages = inventory.pagination.pages;
  const filteredHosts = inventory.rows.map(row => hosts.find(host => host.id === row._id)).filter(Boolean);
  const paginatedHosts = filteredHosts;

  useEffect(() => {
    if (!inventory.loading && page > totalPages) {
      setPage(totalPages);
    }
  }, [page, totalPages, inventory.loading]);

  useEffect(() => {
    if (!active) return undefined;
    const intervalId = window.setInterval(() => {
      setLastSeenRefreshTick((current) => current + 1);
    }, 60 * 1000);

    return () => {
      window.clearInterval(intervalId);
    };
  }, [active]);

  useEffect(() => {
    if (!active) {
      setSelectedHostId(null);
      setIsCreateModalOpen(false);
      setIsGroupsModalOpen(false);
    }
  }, [active]);

  useEffect(() => {
    setHosts((currentHosts) =>
      currentHosts.map((host) => ({
        ...host,
        lastSeen: host.lastSeenAt
          ? formatRelativeFromNow(parseServerTimestamp(host.lastSeenAt))
          : "Never seen",
      }))
    );
  }, [lastSeenRefreshTick, setHosts]);

  useEffect(() => {
    setPage(1);
  }, [groupFilter, pageSize, statusFilter, query, sort]);

  useEffect(() => {
    if (!socket || !active) return;
    const reconnect = () => { refreshInventory(); refreshPresence(); };
    const statusChanged = ({ machine } = {}) => {
      if (!machine?._id) return;
      // An off-page machine can enter the current presence-filtered result.
      if (["online", "offline", "disabled"].includes(statusFilter)) refreshInventory();
      if (visibleIds.split(",").includes(machine._id)) refreshPresence();
    };
    socket.on("connect", reconnect);
    socket.on(socketRoutes.stcMachineStatusChanged, statusChanged);
    return () => { socket.off("connect", reconnect); socket.off(socketRoutes.stcMachineStatusChanged, statusChanged); };
  }, [socket, active, visibleIds, statusFilter, refreshInventory, refreshPresence]);

  const fleetTraffic = useTrafficPage({ids: visibleIds, seconds: 30}, {enabled: active && !!visibleIds, kind: "machine-traffic"});
  useEffect(() => {
    setMachineTrafficByHostId(Object.fromEntries(fleetTraffic.rows.map(row => [row.connection._id, row.traffic])));
  }, [fleetTraffic.rows, setMachineTrafficByHostId]);
  const privateDnsSuffix = String(privateAccess?.network?.dns_suffix || "").trim().replace(/^\.+|\.+$/g, "");
  const defaultPrivateDomain = host => {
    if (host.defaultPrivateDomain) return host.defaultPrivateDomain;
    if (!privateDnsSuffix) return "";
    const peer = (privateAccess?.private_peers || []).find(item => item.machine_id === host.id);
    const label = String(peer?.hostname || "").trim();
    return label ? `${label}.${privateDnsSuffix}` : "";
  };
  const privateDomain = host => {
    const configured = Array.isArray(host.privateDomains) ? host.privateDomains : [];
    const first = configured[0];
    return first?.default ? defaultPrivateDomain(host) : first?.host && first?.suffix
      ? `${first.host}.${first.suffix}`
      : defaultPrivateDomain(host);
  };
  const handleOpenConfig = (hostId, section = "groups") => { setConfigStartSection(section); setSelectedHostId(hostId); router.push({pathname:router.pathname,query:{...router.query,machine:hostId,machineTab:section}},undefined,{shallow:true,scroll:false}); };

  const handleCloseConfig = () => { setSelectedHostId(null); setConfigStartSection("groups"); const query={...router.query};for(const key of ["machine","machineTab","port","portTab","proxy","proxyTab"])delete query[key];router.push({pathname:router.pathname,query},undefined,{shallow:true,scroll:false}); };

  const handleCreateMachine = async (machine) => {
    setIsCreatingMachine(true);

    try {
      const payload = {
        name: machine.name,
        hostname: machine.hostname || "",
      };
      if (machine.group_ids?.length) {
        payload.group_ids = machine.group_ids;
      }
      const response = await axios.post(apiRoutes.addMachine, payload);
      const createdHost = mapMachineToHost(response.data.data);

      setHosts((currentHosts) => [...currentHosts, createdHost]);
      setConfigStartSection("credentials");
      setSelectedHostId(createdHost.id);
      router.push({pathname:router.pathname,query:{...router.query,machine:createdHost.id,machineTab:"credentials"}},undefined,{shallow:true,scroll:false});
      setIsCreateModalOpen(false);
      success(`Machine ${createdHost.name} created`);
      return true;
    } catch (createError) {
      error(createError?.response?.data?.detail || "Could not create machine");
      return false;
    } finally {
      setIsCreatingMachine(false);
    }
  };

  const handleSaveConfig = async (hostId, forwardingConfigs, baselineConfigs) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost) {
      return false;
    }

    // Only explicitly loaded originals can be updated or deleted. Missing
    // records on another page are never inferred to be deleted.
    const currentConfigs = baselineConfigs || currentHost.forwardingConfigs || [];
    const changes=portDraftChanges(currentConfigs,forwardingConfigs,(a,b)=>!forwardingConfigChanged(a,b));
    const configsToDelete=changes.deleted,configsToCreate=changes.created,configsToUpdate=changes.updated;

    setIsSaving(true);

    try {
      const machineResponse = {
        data: {
          data: {
            _id: currentHost.id,
            name: currentHost.name,
            hostname: currentHost.hostname,
            client_hostname: currentHost.clientHostname,
            hostname_override: currentHost.hostnameOverride,
            local_ip: currentHost.localIp,
            public_ip: currentHost.publicIp,
            registration_protected: currentHost.registrationProtected,
            device_binding: currentHost.deviceBinding,
            device_rejected_at: currentHost.deviceRejectedAt,
            is_active: currentHost.isActive,
            connection_status:
              currentHost.connectionStatus ||
              (currentHost.enabled === false
                ? "disabled"
                : currentHost.isActive
                  ? "online"
                  : "offline"),
            auth_required: currentHost.authRequired ?? false,
            last_seen_at: currentHost.lastSeenAt,
            group_ids: currentHost.groupIds || [],
          },
        },
      };

      for (const config of configsToDelete) {
        await axios.post(apiRoutes.deleteConnection, {
          data_id: config.dataId,
        });
      }

      const savedConfigsById = new Map();
      const createdSavedConfigs = [];

      forwardingConfigs
        .filter((config) => config.dataId && !configsToDelete.some((deleted) => deleted.dataId === config.dataId))
        .filter((config) => !configsToUpdate.some((updated) => updated.dataId === config.dataId))
        .forEach((config) => {
          const normalizedFirewall = normalizeFirewallPolicy(config);

          savedConfigsById.set(config.dataId, {
            ...config,
            dataId: config.dataId,
            serviceName: config.serviceName,
            serviceDescription: config.serviceDescription,
            internalIp: config.internalIp,
            internalPort: Number(config.internalPort),
            externalPort: Number(config.externalPort),
            enabled: config.enabled,
            temporary: config.temporary === true,
            managedBy: config.managedBy || "",
            autoRefreshEnabled: config.autoRefreshEnabled ?? false,
            autoRefreshIntervalMinutes: Number(config.autoRefreshIntervalMinutes) || 60,
            autoRefreshedAt: config.autoRefreshedAt || null,
            autoRefreshNextAt: config.autoRefreshNextAt || null,
            firewall: {
              isPublic: normalizedFirewall.isPublic,
              allowedIps: normalizedFirewall.allowedIps,
            },
          });
        });

      for (const config of configsToUpdate) {
        const payload = {
          data_id: config.dataId,
          machine_id: currentHost.id,
          service_name: config.serviceName,
          service_description: config.serviceDescription,
          internalIp: config.internalIp,
          internal_port: Number(config.internalPort),
          external_port: Number(config.externalPort),
          enabled: config.enabled,
          autoRefreshEnabled: config.autoRefreshEnabled ?? false,
          autoRefreshIntervalMinutes:
            Number(config.autoRefreshIntervalMinutes) || 60,
          auto_refresh_enabled: config.autoRefreshEnabled ?? false,
          auto_refresh_interval_minutes: Number(config.autoRefreshIntervalMinutes) || 60,
        };

        const response = config.dataId
          ? await axios.put(apiRoutes.updateConnection, payload)
          : await axios.post(apiRoutes.addConnection, payload);

        const savedConfig = mapConnectionToForwardingConfig(response.data.data);
        const normalizedFirewall = normalizeFirewallPolicy(config);
        const firewallResponse = await axios.put(apiRoutes.updateConnectionFirewallPolicy, {
          data_id: savedConfig.dataId,
          is_public: normalizedFirewall.isPublic,
          allowed_ips: normalizedFirewall.allowedIps,
        });

        savedConfigsById.set(savedConfig.dataId, {
          ...savedConfig,
          autoRefreshEnabled:
            config.autoRefreshEnabled ?? savedConfig.autoRefreshEnabled ?? false,
          autoRefreshIntervalMinutes:
            Number(config.autoRefreshIntervalMinutes) ||
            Number(savedConfig.autoRefreshIntervalMinutes) ||
            60,
          firewall: {
            isPublic: firewallResponse.data?.data?.firewall?.is_public ?? normalizedFirewall.isPublic,
            allowedIps:
              firewallResponse.data?.data?.firewall?.allowed_ips ??
              normalizedFirewall.allowedIps,
          },
        });
      }

      for (const config of configsToCreate) {
        const payload = {
          data_id: config.dataId,
          machine_id: currentHost.id,
          service_name: config.serviceName,
          service_description: config.serviceDescription,
          internalIp: config.internalIp,
          internal_port: Number(config.internalPort),
          external_port: Number(config.externalPort),
          enabled: config.enabled,
          autoRefreshEnabled: config.autoRefreshEnabled ?? false,
          autoRefreshIntervalMinutes:
            Number(config.autoRefreshIntervalMinutes) || 60,
          auto_refresh_enabled: config.autoRefreshEnabled ?? false,
          auto_refresh_interval_minutes: Number(config.autoRefreshIntervalMinutes) || 60,
        };

        const response = await axios.post(apiRoutes.addConnection, payload);
        const savedConfig = mapConnectionToForwardingConfig(response.data.data);
        const normalizedFirewall = normalizeFirewallPolicy(config);
        const firewallResponse = await axios.put(apiRoutes.updateConnectionFirewallPolicy, {
          data_id: savedConfig.dataId,
          is_public: normalizedFirewall.isPublic,
          allowed_ips: normalizedFirewall.allowedIps,
        });

        createdSavedConfigs.push({
          ...savedConfig,
          autoRefreshEnabled:
            config.autoRefreshEnabled ?? savedConfig.autoRefreshEnabled ?? false,
          autoRefreshIntervalMinutes:
            Number(config.autoRefreshIntervalMinutes) ||
            Number(savedConfig.autoRefreshIntervalMinutes) ||
            60,
          firewall: {
            isPublic: firewallResponse.data?.data?.firewall?.is_public ?? normalizedFirewall.isPublic,
            allowedIps:
              firewallResponse.data?.data?.firewall?.allowed_ips ??
              normalizedFirewall.allowedIps,
          },
        });
      }

      let createdConfigIndex = 0;
      const savedConfigs = forwardingConfigs
        .map((config) => {
          if (config.dataId) {
            return savedConfigsById.get(config.dataId);
          }

          const createdConfig = createdSavedConfigs[createdConfigIndex];
          createdConfigIndex += 1;
          return createdConfig;
        })
        .filter(Boolean);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
              ...mergeMachineIntoHost(host, machineResponse.data.data),
              numPorts: Math.max(0,(host.numPorts || 0)-currentConfigs.filter(c=>c.enabled!==false).length+savedConfigs.filter(c=>c.enabled!==false).length),
              portsTotal: Math.max(0,(host.portsTotal || 0)-currentConfigs.length+savedConfigs.length),
              forwardingConfigs: [...(host.forwardingConfigs || []).filter(c=>!currentConfigs.some(original=>original.dataId===c.dataId)),...savedConfigs],
            }
            : host
        )
      );

      refreshPorts();
      success(`Saved port forwarding config for ${currentHost.name}`);
      return { savedConfigs };
    } catch (saveError) {
      error(saveError?.response?.data?.detail || "Could not save port config");
      return false;
    } finally {
      setIsSaving(false);
    }
  };

  const handleDeleteMachine = async (hostId) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost) {
      return false;
    }

    try {
      await axios.post(apiRoutes.deleteMachine, {
        data_id: hostId,
      });

      setHosts((currentHosts) =>
        currentHosts.filter((host) => host.id !== hostId)
      );
      setSelectedHostId(null);
      success(`Machine ${currentHost.name} deleted`);
      return true;
    } catch (deleteError) {
      error(deleteError?.response?.data?.detail || "Could not delete machine");
      return false;
    }
  };

  const handleRefreshMachineToken = async (hostId, headers = {}, replaceDevice = false) => {
    try {
      const response = await axios.post(apiRoutes.refreshMachineToken, {
        ...(replaceDevice ? { replace_device: true } : {}),
        data_id: hostId,
      }, {headers});
      const refreshedHost = mapMachineToHost(response.data.data);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
              ...host,
              registrationProtected: refreshedHost.registrationProtected,
              deviceBinding: refreshedHost.deviceBinding,
              deviceRejectedAt: refreshedHost.deviceRejectedAt,
            }
            : host
        )
      );

      success(`Machine token refreshed for ${refreshedHost.name}`);
      return refreshedHost;
    } catch (refreshError) {
      error(refreshError?.response?.data?.detail || "Could not refresh machine token");
      return null;
    }
  };

  const handleToggleMachine = async (hostId, nextEnabled) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost) {
      return false;
    }

    try {
      const response = await axios.put(apiRoutes.updateMachine, {
        data_id: currentHost.id,
        name: currentHost.name,
        hostname: currentHost.hostnameOverride || "",
        enabled: nextEnabled,
      });
      const updatedHost = mapMachineToHost(response.data.data);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
              ...host,
              ...updatedHost,
              numPorts: host.numPorts,
              forwardingConfigs: host.forwardingConfigs,
            }
            : host
        )
      );

      success(
        `Machine ${currentHost.name} ${nextEnabled ? "enabled" : "disabled"}`
      );
      return true;
    } catch (toggleError) {
      error(
        toggleError?.response?.data?.detail ||
        `Could not ${nextEnabled ? "enable" : "disable"} machine`
      );
      return false;
    }
  };

  const handleToggleTelegramAlerts = async (hostId, nextExcluded) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost) {
      return false;
    }

    try {
      const response = await axios.put(apiRoutes.updateMachine, {
        data_id: currentHost.id,
        name: currentHost.name,
        hostname: currentHost.hostnameOverride || "",
        enabled: currentHost.enabled,
        telegram_alerts_excluded: nextExcluded,
      });
      const updatedHost = mapMachineToHost(response.data.data);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
              ...host,
              ...updatedHost,
              numPorts: host.numPorts,
              forwardingConfigs: host.forwardingConfigs,
            }
            : host
        )
      );

      success(
        `Telegram alerts ${nextExcluded ? "excluded" : "included"} for ${currentHost.name}`
      );
      return true;
    } catch (toggleError) {
      error(
        toggleError?.response?.data?.detail || "Could not update Telegram alert settings"
      );
      return false;
    }
  };

  const handleUpdateMachineDetails = async (hostId, details) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost) {
      return false;
    }

    try {
      const response = await axios.put(apiRoutes.updateMachine, {
        data_id: currentHost.id,
        name: details.name,
        hostname: details.hostname,
        private_domains: details.privateDomains,
        enabled: currentHost.enabled,
      });
      const updatedHost = mapMachineToHost(response.data.data);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
                ...host,
                ...updatedHost,
                numPorts: host.numPorts,
                forwardingConfigs: host.forwardingConfigs,
              }
            : host
        )
      );

      success(`Updated machine details for ${details.name}`);
      return true;
    } catch (updateError) {
      error(updateError?.response?.data?.detail || "Could not update machine details");
      return false;
    }
  };

  const handleUpdateClientSetup = async (hostId, clientSetup) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost) {
      return null;
    }

    try {
      const response = await axios.put(apiRoutes.updateMachine, {
        data_id: currentHost.id,
        name: currentHost.name,
        hostname: currentHost.hostnameOverride || "",
        enabled: currentHost.enabled,
        client_setup_public_base_url: clientSetup.publicBaseUrl || "",
        client_setup_rathole_server_address:
          clientSetup.ratholeServerAddress || "",
        client_setup_service_domain: clientSetup.serviceDomain || "",
      });
      const updatedHost = mapMachineToHost(response.data.data);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
                ...host,
                ...updatedHost,
                numPorts: host.numPorts,
                forwardingConfigs: host.forwardingConfigs,
              }
            : host
        )
      );

      success(`Updated client setup for ${currentHost.name}`);
      return updatedHost;
    } catch (updateError) {
      error(updateError?.response?.data?.detail || "Could not update client setup");
      return null;
    }
  };

  const handleRequestClientUpdate = async (hostId) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost) {
      return null;
    }

    try {
      const response = await axios.post(apiRoutes.requestClientUpdate, {
        data_id: hostId,
      });
      const updatedHost = mapMachineToHost(response.data.data);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
              ...host,
              ...updatedHost,
              numPorts: host.numPorts,
              forwardingConfigs: host.forwardingConfigs,
            }
            : host
        )
      );

      success(`Requested client update for ${currentHost.name}`);
      return updatedHost;
    } catch (requestError) {
      error(
        requestError?.response?.data?.detail || "Could not request client update"
      );
      return null;
    }
  };

  const handleRefreshConnection = async (hostId, connectionId) => {
    const currentHost = hosts.find((host) => host.id === hostId);
    if (!currentHost || !connectionId) {
      return null;
    }

    try {
      const response = await axios.post(apiRoutes.refreshConnection, {
        data_id: connectionId,
      });
      const refreshedConfig = mapConnectionToForwardingConfig(response.data.data);

      setHosts((currentHosts) =>
        currentHosts.map((host) =>
          host.id === hostId
            ? {
              ...host,
              forwardingConfigs: [...(host.forwardingConfigs || []).filter(config=>config.dataId!==refreshedConfig.dataId),refreshedConfig],
            }
            : host
        )
      );

      success(`Refreshed ${refreshedConfig.serviceName || "service"}`);
      return refreshedConfig;
    } catch (refreshError) {
      error(refreshError?.response?.data?.detail || "Could not refresh service");
      return null;
    }
  };

  const mergeHostAfterMachineResponse = (hostId, machinePayload) => {
    const updated = mapMachineToHost(machinePayload);
    setHosts((currentHosts) =>
      currentHosts.map((host) =>
        host.id === hostId
          ? {
            ...host,
            ...updated,
            numPorts: host.numPorts,
            forwardingConfigs: host.forwardingConfigs,
          }
          : host
      )
    );
  };

  const handleAddMachineToGroup = async (hostId, groupId) => {
    const response = await axios.post(apiRoutes.addMachineToGroup, {
      machine_id: hostId,
      group_id: groupId,
    });
    mergeHostAfterMachineResponse(hostId, response.data.data);
  };

  const handleRemoveMachineFromGroup = async (hostId, groupId) => {
    const response = await axios.post(apiRoutes.removeMachineFromGroup, {
      machine_id: hostId,
      group_id: groupId,
    });
    mergeHostAfterMachineResponse(hostId, response.data.data);
  };

  const reloadMachineGroups = async () => {
    inventory.resource.invalidate("groups");
    inventory.refresh();
  };

  const handleCreateGroup = async (name) => {
    try {
      const response = await axios.post(apiRoutes.addGroup, { name });
      await reloadMachineGroups();
      success(`Group "${name}" created`);
      return response.data?.data || { name };
    } catch (createGroupError) {
      error(createGroupError?.response?.data?.detail || "Could not create group");
      return false;
    }
  };

  const handleRenameGroup = async (groupId, name) => {
    try {
      await axios.put(apiRoutes.updateGroup, { data_id: groupId, name });
      await reloadMachineGroups();
      success("Group renamed");
      return true;
    } catch (renameError) {
      error(renameError?.response?.data?.detail || "Could not rename group");
      return false;
    }
  };

  const handleDeleteGroup = async (groupId) => {
    try {
      await axios.post(apiRoutes.deleteGroup, { data_id: groupId });
      setHosts((currentHosts) =>
        currentHosts.map((host) => ({
          ...host,
          groupIds: (host.groupIds || []).filter((id) => id !== groupId),
        }))
      );
      await reloadMachineGroups();
      success("Group deleted");
    } catch (deleteGroupError) {
      error(deleteGroupError?.response?.data?.detail || "Could not delete group");
    }
  };

  return (
    <div className="flex h-full min-h-0 justify-center">
      <div className="workspace-page">
        <PageHeader eyebrow="Infrastructure" title="Machines" description="Your fleet at a glance. Manage ports, public addresses, and client connections." />

        <div className="machine-list-pane flex min-h-0 flex-1 flex-col">
          {inventory.error && <p role="alert" className="mb-3 text-sm text-red-600 dark:text-red-400">{inventory.error} <button type="button" onClick={inventory.refresh} className="underline">Try again</button></p>}
          {isLoading ? (
            <p className="text-sm text-zinc-500 dark:text-zinc-400">
              Loading machines...
            </p>
          ) : (
            <>
              {workspaceSummary?.machines?.total === 0 && !query && groupFilter === "all" && statusFilter === "all" ? (
                <div className="rounded-2xl border border-dashed border-zinc-300 bg-zinc-50 px-6 py-10 text-center dark:border-zinc-700 dark:bg-zinc-900/60">
                  <p className="text-lg font-medium text-zinc-900 dark:text-zinc-100">
                    No machines yet
                  </p>
                  <p className="mt-2 text-sm text-zinc-500 dark:text-zinc-400">
                    Create the first machine, copy its bootstrap command, then
                    start adding port pairs.
                  </p>
                  <WorkspaceButton className="mt-4" onClick={() => setIsCreateModalOpen(true)}><IconPlus size={16} />Create machine</WorkspaceButton>
                </div>
              ) : (
                <>
                  <InventoryToolbar label="Machine tools"
                    search={<SearchField label="Search machines" value={query} onChange={setQuery} placeholder="Search machines…" />}
                    status={<SearchSelect label="Machine status" className="md:!w-32" value={statusFilter} onChange={setStatusFilter} options={[{value:"all",label:"All"},{value:"online",label:"Online"},{value:"offline",label:"Offline"},{value:"disabled",label:"Disabled"}]} />}
                    filtered={groupFilter !== ALL_GROUPS_FILTER || sort !== "name"}
                    filters={[
                      {label:"Group",control:<InventorySelect kind="groups" label="Filter machine group" value={groupFilter} onChange={setGroupFilter} extraOptions={[{value:ALL_GROUPS_FILTER,label:"All groups"}]} />},
                      {label:"Sort machines",control:<SearchSelect label="Sort machines" value={sort} onChange={setSort} options={INVENTORY_SORT_OPTIONS} />},
                    ]}
                    secondaryActions={<WorkspaceButton variant="secondary" aria-label="Groups" onClick={()=>setIsGroupsModalOpen(true)}><IconFolder size={16} />Groups</WorkspaceButton>}
                    primaryActions={<WorkspaceButton aria-label="Create machine" onClick={()=>setIsCreateModalOpen(true)}><IconPlus size={16} /><span className="md:hidden">Create</span><span className="hidden md:inline">Create machine</span></WorkspaceButton>}
                  />

                  <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl bg-surface">

                    {inventory.loading ? <p role="status" className="p-5 text-sm text-muted-foreground">Loading matches…</p> : paginatedHosts.length > 0 ? (
                      <div
                        className="data-scroll"
                        style={{ scrollbarGutter: "stable" }}
                      >
                        <Table aria-label="Machines"><TableHeader><TableRow><TableHead>Machine</TableHead><TableHead className="hidden w-[22%] lg:table-cell">Connection</TableHead><TableHead className="hidden w-[20%] md:table-cell">Group</TableHead><TableHead className="w-20 text-right">Ports</TableHead><TableHead className="hidden w-56 text-right lg:table-cell">Traffic · 30s</TableHead></TableRow></TableHeader><TableBody>
                          {paginatedHosts.map((host) => (
                            <HostItem
                              key={host.id}
                              machineId={host.id}
                              name={host.name}
                              privateDomain={privateDomain(host)}
                              defaultPrivateDomain={defaultPrivateDomain(host)}
                              hostname={host.hostname}
                              kind={host.kind}
                              via={host.via}
                              targetHealth={host.targetHealth}
                              enabled={host.enabled}
                              clientOs={host.clientOs}
                              clientOsId={host.clientOsId}
                              clientOsName={host.clientOsName}
                              clientArch={host.clientArch}
                              clientCountry={host.clientCountry}
                              groupLabels={(host.groupLabels || []).map(group => group.name)}
                              localIp={host.localIp}
                              privateIps={host.privateIps}
                              clientVersion={host.clientVersion}
                              clientUpdateAvailable={host.clientUpdateAvailable}
                              latestClientVersion={host.latestClientVersion}
                              forwardingConfigs={host.forwardingConfigs}
                              isActive={host.isActive}
                              connectionStatus={host.connectionStatus}
                              isDark={isDark}
                              numPorts={host.numPorts}
                              showGroupColumn
                              showPublicIp={false}
                              showStatus={false}
                              showLastSeen
                              lastSeen={host.lastSeen}
                              trafficSamples={machineTrafficByHostId[host.id] || []}
                              onClick={() => host.kind === "virtual_host" && host.via?.id
                                ? handleOpenConfig(host.via.id, "virtual-hosts")
                                : handleOpenConfig(host.id)}
                            />
                          ))}
                        </TableBody></Table>
                      </div>
                    ) : (
                      <div className="px-5 py-10 text-center">
                        <p className="text-sm font-medium text-zinc-900 dark:text-zinc-100">
                          No machines match the current filters
                        </p>
                        <p className="mt-2 text-sm text-zinc-500 dark:text-zinc-400">
                          Adjust the status filter to see more machines.
                        </p>
                      </div>
                    )}

                    {filteredHosts.length > 0 ? (
                      <ResultsPagination count={inventory.pagination.total} noun="Machines" page={page} pages={totalPages} pageSize={numericPageSize} onPage={setPage} onPageSize={setPageSize} sizes={MACHINE_PAGE_SIZE_OPTIONS.map(option => Number(option.value))} />
                    ) : null}
                  </div>
                </>
              )}
            </>
          )}
        </div>
      </div>
      <MachineCreateModal
        opened={isCreateModalOpen}
        onClose={() => setIsCreateModalOpen(false)}
        onCreate={handleCreateMachine}
        isCreating={isCreatingMachine}
        groups={machineGroups}
      />
      <MachineGroupsModal
        opened={isGroupsModalOpen}
        onClose={() => setIsGroupsModalOpen(false)}
        groups={machineGroups}
        machines={hosts}
        onCreateGroup={handleCreateGroup}
        onRenameGroup={handleRenameGroup}
        onDeleteGroup={handleDeleteGroup}
        onAddMachineToGroup={handleAddMachineToGroup}
        onRemoveMachineFromGroup={handleRemoveMachineFromGroup}
      />
      {selectedHost?.kind === "virtual_host" ? (
        virtualProviderId ? null : <VirtualHostDetails host={selectedHost} privateDomain={privateDomain(selectedHost)} onClose={handleCloseConfig} />
      ) : <HostConfigPopup
        onVirtualHostsChanged={() => inventory.resource.invalidate()}
        onRefreshPorts={refreshPorts}
        initialSection={configStartSection}
        host={selectedHost}
        privateDomain={selectedHost ? privateDomain(selectedHost) : ""}
        defaultPrivateDomain={selectedHost ? defaultPrivateDomain(selectedHost) : ""}
        privateDnsSuffix={privateDnsSuffix || "phub"}
        opened={Boolean(selectedHost)}
        onClose={handleCloseConfig}
        onSave={handleSaveConfig}
        onUpdateMachineDetails={handleUpdateMachineDetails}
        onUpdateClientSetup={handleUpdateClientSetup}
        onDeleteMachine={handleDeleteMachine}
        onToggleMachine={handleToggleMachine}
        onToggleTelegramAlerts={handleToggleTelegramAlerts}
        onRefreshMachineToken={handleRefreshMachineToken}
        onRequestClientUpdate={handleRequestClientUpdate}
        onRefreshConnection={handleRefreshConnection}
        onCreateGroup={handleCreateGroup}
        onAddMachineToGroup={handleAddMachineToGroup}
        onRemoveMachineFromGroup={handleRemoveMachineFromGroup}
        groups={groupsWithMachineCounts}
        isSaving={isSaving}
      />}
    </div>
  );
}
