// Server timestamps are naive UTC (no tz suffix); parse them as UTC, not browser-local.
export function parseServerDate(ts: string): Date {
  return new Date(/[zZ]|[+-]\d{2}:?\d{2}$/.test(ts) ? ts : ts + "Z");
}

export function clock(d: Date): string {
  return d.toLocaleTimeString("tr-TR");
}

// With the date unless it was today: the time alone would make last week's alert look like a new one.
export function when(ts: string): string {
  const d = parseServerDate(ts);
  const today = d.toDateString() === new Date().toDateString();
  return today ? clock(d) : `${d.toLocaleDateString("tr-TR")} ${clock(d)}`;
}

export function ago(ts: string): string {
  const secs = Math.max(0, (Date.now() - parseServerDate(ts).getTime()) / 1000);
  if (secs < 60) return "az önce";
  if (secs < 3600) return `${Math.floor(secs / 60)} dk önce`;
  if (secs < 86400) return `${Math.floor(secs / 3600)} sa önce`;
  return `${Math.floor(secs / 86400)} gün önce`;
}
