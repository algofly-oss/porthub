import { useEffect, useState } from "react";
import { virtualHostHealth } from "@/shared/utils/virtual-host-health.mjs";
import { Tooltip } from "@/components/ui/tooltip";
import MachineOsIcon from "@/components/ui/machine-os-icon";
import { countryDetails, platformLabel } from "@/shared/utils/machine-platform.mjs";
import { TableRow, TableCell } from "@/components/ui/table";
import { IconClock, IconCopy, IconFolder } from "@tabler/icons-react";
import useToast from "@/shared/hooks/useToast";
import TrafficSparkline from "@/components/ui/traffic-sparkline";
import { formatClientVersion } from "@/shared/utils/client-version.mjs";

export default function HostItem({ name, hostname, kind, via, targetHealth, enabled, privateDomain = "", groupLabels = [], localIp, privateIps = [], clientVersion, clientUpdateAvailable, latestClientVersion, clientOs = "", clientOsId = "", clientOsName = "", clientArch = "", clientCountry = "", forwardingConfigs = [], isActive, connectionStatus, lastSeen, trafficSamples = [], onClick }) {
  const [, refreshHealth] = useState(0);
  useEffect(() => {
    if (kind !== "virtual_host" || !Number.isFinite(targetHealth?.checked_at)) return;
    const delay = targetHealth.checked_at + 60_000 - Date.now();
    if (delay <= 0) return;
    const timer = setTimeout(() => refreshHealth(value => value + 1), delay + 10);
    return () => clearTimeout(timer);
  }, [kind, targetHealth?.checked_at]);
  const { success, error } = useToast();
  const copyValue = async (event, value, label) => {
    event.stopPropagation();
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const input = document.createElement("textarea");
        input.value = value;
        input.style.position = "fixed";
        input.style.top = "-9999px";
        document.body.appendChild(input);
        try {
          input.select();
          if (!document.execCommand("copy")) throw new Error("Copy failed");
        } finally { input.remove(); }
      }
      success(`${label} copied`);
    } catch { error(`Could not copy ${label.toLowerCase()}`); }
  };
  const privateAddress = privateIps.length ? privateIps.map(ip => (
    <span key={ip} className="inline-flex min-w-0 items-center gap-1">
      <span className="truncate">{ip}</span>
      <button type="button" onClick={event => copyValue(event, ip, "Private IP")}
        aria-label={`Copy private IP ${ip}`} title="Copy private IP"
        className="inline-flex shrink-0 items-center rounded p-1 hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2">
        <IconCopy size={12} />
      </button>
    </span>
  )) : "Not enrolled";
  const status = connectionStatus || (isActive ? "online" : "offline");
  const virtual = kind === "virtual_host";
  let indicator = status;
  let providerLabel = "";
  if (virtual) {
    const health = virtualHostHealth({ enabled, via, targetHealth });
    indicator = health.indicator;
    providerLabel = health.label;
  }
  const dotColor = { online: "bg-emerald-500", offline: "bg-red-600 dark:bg-red-400", auth_required: "bg-amber-400", warning: "bg-amber-400" }[indicator] || "bg-zinc-500";
  const statusLabel = virtual ? `Virtual host via ${via?.name || "serving agent"}` : { online: "Online", offline: "Offline", disabled: "Disabled", auth_required: "Auth required" }[status] || "Offline";
  const labels = groupLabels.filter(Boolean);
  const activePorts = forwardingConfigs.filter(port => port.enabled !== false).length;
  const temporaryPorts = forwardingConfigs.filter(port => port.temporary === true && port.enabled !== false).length;
  const clientVersionLabel = formatClientVersion(clientVersion, "");
  const latestClientVersionLabel = formatClientVersion(latestClientVersion);
  const osLabel = platformLabel(clientOs, clientOsName, clientArch);
  const { flag, name: countryName } = countryDetails(clientCountry);
  return <TableRow className="group cursor-pointer" data-machine-status={indicator} onClick={onClick}>
    <TableCell className="py-3">
      <div className="flex min-w-0 items-start gap-3">
        <span className="min-w-0 flex-1">
          <span className="flex min-w-0 items-center gap-1">
            <span aria-hidden="true" className={`mr-2 h-2 w-2 shrink-0 rounded-full ${dotColor}`} />
            <button type="button" className="min-w-0 truncate rounded text-left text-[15px] font-medium" aria-label={`Configure ${name}`}>{name}</button>
            {privateDomain && <button type="button" onClick={event => copyValue(event, privateDomain, "PortHub hostname")}
              aria-label={`Copy PortHub hostname ${privateDomain}`} title={`Copy ${privateDomain}`}
              className="inline-flex shrink-0 items-center rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2">
              <IconCopy size={14} />
            </button>}
            {temporaryPorts > 0 && <Tooltip label={`${temporaryPorts} active temporary ${temporaryPorts === 1 ? "port" : "ports"} · Removed when the CLI exposure stops or expires`} withArrow openDelay={150}>
              <span aria-label={`${temporaryPorts} active temporary ${temporaryPorts === 1 ? "port" : "ports"}`} className="ml-1 inline-flex shrink-0 items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium text-amber-800 dark:text-amber-200">
                <IconClock size={12} aria-hidden="true" />
                {temporaryPorts} temporary
              </span>
            </Tooltip>}
            {(osLabel || flag) && <span className="ml-1 inline-flex h-7 shrink-0 items-center rounded-lg border border-border/60 bg-muted/60 px-1">
              {osLabel && <Tooltip label={osLabel} withArrow openDelay={150}>
                <span className="inline-flex h-5 w-6 items-center justify-center text-foreground/75" role="img" aria-label={osLabel}>
                  <MachineOsIcon os={clientOs} distribution={clientOsId} size={15} className={clientOsId === "ubuntu" ? "text-orange-600 dark:text-orange-400" : clientOs === "windows" ? "text-sky-600 dark:text-sky-400" : ""} />
                </span>
              </Tooltip>}
              {osLabel && flag && <span className="mx-0.5 h-3 w-px bg-border" aria-hidden="true" />}
              {flag && <Tooltip label={countryName} withArrow openDelay={150}>
                <span className="inline-flex h-5 w-6 items-center justify-center text-base leading-none" role="img" aria-label={countryName}>{flag}</span>
              </Tooltip>}
            </span>}
          </span>
          <span className="mt-1 block pl-5 text-xs text-muted-foreground"><span className={virtual ? "" : status === "online" ? "text-emerald-700 dark:text-emerald-400" : status === "offline" ? "text-red-700 dark:text-red-400" : status === "auth_required" ? "text-amber-700 dark:text-amber-400" : ""}>{statusLabel}</span>{virtual && <> · {providerLabel}</>}{!virtual && <> · <span title={hostname || "Awaiting client"}>{hostname || "Awaiting client"}</span></>}{!virtual && status !== "online" && lastSeen ? <> · {lastSeen}</> : null}{clientVersionLabel ? <> · <span className={clientUpdateAvailable ? "text-amber-700 dark:text-amber-400" : ""} title={clientUpdateAvailable ? `Update available: ${latestClientVersionLabel}` : "Latest client version"}>{clientVersionLabel}</span></> : ""}</span>
        </span>
      </div>
      <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 pl-5 text-xs text-muted-foreground lg:hidden">{localIp && <span className="inline-flex items-center gap-1 font-mono">LAN {localIp}<button type="button" onClick={event => copyValue(event, localIp, "LAN IP")} aria-label={`Copy LAN IP ${localIp}`} title="Copy LAN IP" className="inline-flex shrink-0 items-center rounded p-1 hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2"><IconCopy size={12} /></button></span>}{privateIps.length > 0 && <span className="inline-flex items-center gap-2 font-mono">PAN {privateAddress}</span>}{labels.length > 0 && <span>{labels.join(" · ")}</span>}</div>
    </TableCell>
    <TableCell className="hidden lg:table-cell"><p className="inline-flex max-w-full items-center gap-1 truncate font-mono text-xs"><span className="mr-2 font-sans text-[11px] text-muted-foreground">LAN</span>{localIp || "Not reported"}{localIp && <button type="button" onClick={event => copyValue(event, localIp, "LAN IP")} aria-label={`Copy LAN IP ${localIp}`} title="Copy LAN IP" className="inline-flex shrink-0 items-center rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2"><IconCopy size={12} /></button>}</p><div className="mt-1.5 flex flex-wrap items-center gap-x-2 font-mono text-xs text-muted-foreground"><span className="font-sans text-[11px]">PAN</span>{privateAddress}</div></TableCell>
    <TableCell className="hidden md:table-cell"><span className="inline-flex max-w-full items-center gap-2 text-xs text-muted-foreground" title={labels.join(", ")}>{labels.length ? <><IconFolder size={15} className="shrink-0" /><span className="truncate">{labels[0]}</span>{labels.length > 1 && <span>+{labels.length - 1}</span>}</> : "—"}</span></TableCell>
    {virtual ? <TableCell className="text-right" aria-label="Port forwarding is managed on the serving agent">—</TableCell> : <TableCell className="text-right" aria-label={`${activePorts} of ${forwardingConfigs.length} ports enabled`}><p className="text-sm font-medium tabular-nums" title={`${activePorts} active of ${forwardingConfigs.length} registered ports`}>{activePorts}{forwardingConfigs.length > activePorts && <span className="font-normal text-muted-foreground"> / {forwardingConfigs.length}</span>}</p></TableCell>}
    <TableCell className="hidden lg:table-cell"><div className="ml-auto w-40">{virtual ? <span className="block text-right text-muted-foreground">—</span> : <TrafficSparkline samples={trafficSamples} label={`${name} traffic`} />}</div></TableCell>
  </TableRow>;
}
