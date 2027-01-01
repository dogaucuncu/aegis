// REST client for the Aegis SOC server.
const BASE = import.meta.env?.VITE_API_URL ?? "http://127.0.0.1:8000"; // (the tests run without Vite)

export interface Alert {
  id: number;
  created_at: string;
  rule_id: string;
  severity: string;
  title: string;
  description: string;
  agent_id?: string | null;
  event_id?: number | null;
  status: string;
  count: number;
  last_seen?: string | null;
  assignee?: string | null;
  note?: string | null;
  tags?: string | null;
  tactic?: string | null;
  technique?: string | null;
}

export interface Agent {
  agent_id: string;
  first_seen: string;
  last_seen: string;
  version?: string | null;
  event_count: number;
}

export interface Triage {
  assignee?: string;
  note?: string;
  tags?: string;
}

export interface AegisEvent {
  id: number;
  agent_id: string;
  event_type: string;
  timestamp: string;
  data: Record<string, unknown>;
  prev_hash?: string | null;
  hash?: string | null;
  signed?: boolean;
}

export interface Integrity {
  total_events: number;
  valid: boolean;
  broken_at_event_id: number | null;
  message: string;
}

export interface Stats {
  alerts_total: number;
  alerts_open: number;
  events_total: number;
  blocked_ips: number;
  by_severity: Record<string, number>;
  by_tactic: Record<string, number>;
  by_rule: Record<string, number>;
  events_by_type: Record<string, number>;
  top_agents: Record<string, number>;
}

export interface BlockedIP {
  ip: string;
  reason?: string | null;
  rule_id?: string | null;
  created_at: string;
}

// Per-endpoint TPM 2.0 measured-boot attestation status (Milestone 7).
export type AttestResult = "pass" | "pcr_drift" | "attestation_fail" | null;

export interface Attestation {
  agent_id: string;
  enrolled_at: string;
  pcr_count: number;
  selection: number[];
  last_result: AttestResult;
  last_reason: string;
  drifted_pcrs: number[];
  source_ip?: string | null;
  last_seen?: string | null;
}

// Which alerts to list; "" = all. `rule` is a rule id or its beginning.
export interface AlertFilter {
  severity?: string;
  status?: string;
  rule?: string;
}

export const LIST_LIMIT = 200; // alerts or events in a list
export const PORT_REPORT_LIMIT = 1000; // the most the server gives at once

// The server is there but said no. `message` has its reason.
export class ApiError extends Error {
  readonly status: number;
  readonly keySent: boolean;

  constructor(status: number, message: string, keySent: boolean) {
    super(message);
    this.status = status;
    this.keySent = keySent;
  }
}

// Kept only until the tab is closed: an API key may do everything, and the next person at this
// computer should not find it.
const KEY_ITEM = "aegis-api-key";
let apiKey = "";
try {
  apiKey = sessionStorage.getItem(KEY_ITEM) ?? "";
} catch {
  /* The browser allows no storage: the key is forgotten when the page is loaded again. */
}

export function setApiKey(key: string) {
  apiKey = key;
  try {
    sessionStorage.setItem(KEY_ITEM, key);
  } catch {
    /* as above */
  }
}

async function refusal(path: string, res: Response): Promise<ApiError> {
  const detail = (await res.json().catch(() => null))?.detail ?? res.statusText;
  const reason = Array.isArray(detail) ? detail.map((d) => d.msg).join(", ") : String(detail);
  return new ApiError(res.status, `HTTP ${res.status} ${reason} (${path.split("?")[0]})`, apiKey !== "");
}

// Every request goes through here. Fails with an ApiError, or with another Error if no answer came.
export async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (apiKey) headers.set("X-API-Key", apiKey);
  const res = await fetch(BASE + path, { signal: AbortSignal.timeout(60_000), ...init, headers });
  if (!res.ok) throw await refusal(path, res);
  return res;
}

const get = <T>(path: string) => request(path).then((res) => res.json() as Promise<T>);

export const api = {
  base: BASE,
  alerts: (filter: AlertFilter = {}) =>
    get<Alert[]>(`/api/alerts?${new URLSearchParams({ limit: String(LIST_LIMIT), ...filter })}`),
  events: () => get<AegisEvent[]>(`/api/events?limit=${LIST_LIMIT}`),
  openPorts: () => get<AegisEvent[]>(`/api/events?event_type=open_port&limit=${PORT_REPORT_LIMIT}`),
  agents: () => get<Agent[]>("/api/agents"),
  integrity: () => get<Integrity>("/api/integrity/verify"),
  stats: () => get<Stats>("/api/stats"),
  blocklist: () => get<BlockedIP[]>("/api/blocklist"),
  attestation: () => get<Attestation[]>("/api/attest/status"),
  unblockIp: (ip: string) => request(`/api/blocklist/${encodeURIComponent(ip)}`, { method: "DELETE" }),
  updateAlertStatus: (id: number, status: string) =>
    request(`/api/alerts/${id}/status?status=${status}`, { method: "POST" }),
  updateAlertTriage: (id: number, body: Triage) =>
    request(`/api/alerts/${id}/triage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
};
