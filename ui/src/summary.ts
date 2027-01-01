// What the panels show, worked out from what the server sends.
import type { AegisEvent } from "./api";

// The severities of the rules, heaviest first.
export const SEVERITIES = ["critical", "high", "medium", "low"];

// Alerts per severity. A scanner or an ML service may send others: they count as "other", so that the
// numbers still add up. Older alerts can have theirs in capitals.
export function countSeverities(bySeverity: Record<string, number>): Record<string, number> {
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, other: 0 };
  for (const [name, n] of Object.entries(bySeverity)) {
    const severity = name.toLowerCase();
    counts[SEVERITIES.includes(severity) ? severity : "other"] += n;
  }
  return counts;
}

// "200+" where the server was asked for at most 200 and there may be more.
export function countUpTo(limit: number, received: number, shown = received): string {
  return received < limit ? `${shown}` : `${shown}+`;
}

export interface OpenPort {
  address: string;
  service: string;
  seen: string;
}

// Each scan reports all open ports again, so only the newest report of a port counts (they come first).
export function openPorts(events: AegisEvent[]): OpenPort[] {
  const ports = new Map<string, OpenPort>();
  for (const { data, timestamp } of events) {
    const address = `${data.host ?? "?"}:${data.port ?? "?"}`;
    if (!ports.has(address)) ports.set(address, { address, service: String(data.service ?? ""), seen: timestamp });
  }
  return [...ports.values()];
}
