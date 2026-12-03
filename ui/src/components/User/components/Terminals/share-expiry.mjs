export const expiryUnits = { seconds: 1000, minutes: 60000, hours: 3600000, days: 86400000, months: 30 * 86400000, years: 365 * 86400000 };
export function expiryDeadline(amount, unit, now = Date.now()) {
  const value = Number(amount), scale = expiryUnits[unit];
  const duration = Math.round(value * scale);
  if (!Number.isFinite(value) || value <= 0 || !scale || duration < 1000 || duration > 100 * expiryUnits.years) return null;
  return now + duration;
}
export function remainingExpiry(deadline, now = Date.now()) {
  const seconds = Math.ceil((deadline - now) / 1000);
  if (seconds <= 0) return "Expired";
  for (const [name, count] of [["day",86400],["hour",3600],["minute",60],["second",1]]) {
    if (seconds >= count) {
      const n = Math.floor(seconds / count);
      return `${n} ${name}${n === 1 ? "" : "s"} remaining`;
    }
  }
}
