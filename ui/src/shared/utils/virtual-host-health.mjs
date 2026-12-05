export function virtualHostHealth({ enabled, via, target_health, targetHealth }, now = Date.now()) {
  if (enabled === false) return { indicator: "disabled", label: "Disabled" };
  if (via?.online === false) return { indicator: "offline", label: "Serving agent offline" };
  if (!via?.online) return { indicator: "unknown", label: "Serving agent status unknown" };
  if (!via.supports_virtual_hosts) return { indicator: "warning", label: "Agent update needed" };
  const health = target_health || targetHealth;
  const age = now - health?.checked_at;
  if (!Number.isFinite(health?.checked_at) || age < 0 || age >= 60_000)
    return { indicator: "unknown", label: "Target status unavailable" };
  if (health.state === "reachable") return { indicator: "online", label: "Target reachable" };
  if (health.state === "unreachable") return { indicator: "offline", label: "Target unreachable" };
  return { indicator: "unknown", label: "Target status unavailable" };
}
