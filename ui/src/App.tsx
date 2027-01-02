import { useRef, useState } from "react";
import { api, ApiError } from "./api";
import type { AlertFilter } from "./api";
import { usePolling } from "./hooks/usePolling";
import { useSSE } from "./hooks/useSSE";
import { countSeverities } from "./summary";
import { clock } from "./time";
import { StatCard } from "./components/StatCard";
import { IntegrityBadge } from "./components/IntegrityBadge";
import { AlertsTable } from "./components/AlertsTable";
import { EventsTable } from "./components/EventsTable";
import { AgentsPanel } from "./components/AgentsPanel";
import { ScanPanel } from "./components/ScanPanel";
import { MlPanel } from "./components/MlPanel";
import { SeverityChart } from "./components/SeverityChart";
import { ThreatOverview } from "./components/ThreatOverview";
import { BlocklistPanel } from "./components/BlocklistPanel";
import { AttestationPanel } from "./components/AttestationPanel";
import { Problem } from "./components/Problem";
import {
  ShieldCheckIcon,
  ActivityIcon,
  AlertTriangleIcon,
  LayersIcon,
  BoltIcon,
} from "./components/icons";

// Something the user wanted to change and the server did not.
interface Failure {
  what: string;
  error: Error;
  retry: () => void;
}

function connectionState(error: Error | null | undefined): string {
  if (!error) return "Sunucu bağlı";
  if (!(error instanceof ApiError)) return "Sunucuya erişilemiyor";
  return error.status === 401 ? "API anahtarı gerekli" : "Sunucu hata veriyor";
}

export default function App() {
  const [filter, setFilter] = useState<AlertFilter>({});

  // Since SSE drives live updates, polling remains as a slow fallback.
  const statsQ = usePolling(api.stats);
  const alertsQ = usePolling(() => api.alerts(filter), { key: JSON.stringify(filter) });
  const eventsQ = usePolling(api.events);
  const portsQ = usePolling(api.openPorts);
  const vulnsQ = usePolling(() => api.alerts({ rule: "vuln-" }));
  const mlQ = usePolling(() => api.alerts({ rule: "ml-" }));
  const agentsQ = usePolling(api.agents);
  const blocklistQ = usePolling(api.blocklist);
  const attestQ = usePolling(api.attestation);
  const live = [statsQ, alertsQ, eventsQ, portsQ, vulnsQ, mlQ, agentsQ, blocklistQ, attestQ];
  const refresh = () => live.forEach((q) => q.refresh());

  // Much less often: the server recomputes the hash of every event for it.
  const integrityQ = usePolling(api.integrity, { every: 300_000 });

  const error = [...live, integrityQ].find((q) => q.error)?.error;
  const loaded = live.some((q) => q.data);
  const stats = statsQ.data;
  const severities = countSeverities(stats?.by_severity ?? {});

  const [liveCount, setLiveCount] = useState(0);
  const refreshTimer = useRef(0);
  const lastRefresh = useRef(0);

  // SSE: count a new alert and load everything again. At most every 3 seconds: an attack can raise many.
  useSSE("/api/stream", "alert", () => {
    setLiveCount((c) => c + 1);
    if (refreshTimer.current) return;
    refreshTimer.current = window.setTimeout(() => {
      refreshTimer.current = 0;
      lastRefresh.current = Date.now();
      refresh();
    }, Math.max(400, lastRefresh.current + 3000 - Date.now()));
  });

  const [failure, setFailure] = useState<Failure | null>(null);

  // Resolves to false, and the page says why, if the server did not do it.
  const change = async (what: string, action: () => Promise<unknown>): Promise<boolean> => {
    try {
      await action();
      return true;
    } catch (e) {
      setFailure({ what, error: e as Error, retry: () => change(what, action) });
      return false;
    } finally {
      refresh();
    }
  };

  const retry = () => {
    setFailure(null);
    failure?.retry();
  };

  const keyEntered = () => {
    refresh();
    integrityQ.refresh();
    retry();
  };

  return (
    <div className="mx-auto max-w-7xl px-5 py-7 sm:px-6">
      {/* Top bar */}
      <header className="mb-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="relative grid h-11 w-11 place-items-center rounded-xl bg-gradient-to-br from-sky-500/25 to-indigo-500/10 text-sky-300 ring-1 ring-inset ring-sky-400/30">
            <span className="absolute inset-0 rounded-xl bg-sky-400/10 blur-md" aria-hidden="true" />
            <ShieldCheckIcon size={22} className="relative" />
          </div>
          <div>
            <h1 className="text-[1.35rem] font-bold leading-tight tracking-tight text-slate-50">
              Aegis <span className="text-sky-400">SOC</span>
            </h1>
            <p className="text-xs text-slate-500">Mini Güvenlik Operasyon Merkezi</p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 text-sm">
          {liveCount > 0 && (
            <span className="chip border-sky-500/30 bg-sky-500/10 text-sky-300">
              <BoltIcon size={13} />
              canlı · {liveCount} yeni
            </span>
          )}
          <div
            className="flex items-center gap-2 rounded-full border border-white/[0.07] bg-white/[0.03] px-3 py-1.5"
            role="status"
            aria-live="polite"
          >
            <span className="relative flex h-2.5 w-2.5" aria-hidden="true">
              {!error && (
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400/70" />
              )}
              <span
                className={`relative inline-flex h-2.5 w-2.5 rounded-full ${
                  error ? "bg-red-500" : "bg-emerald-400"
                }`}
              />
            </span>
            <span className="text-xs text-slate-400">{connectionState(error)}</span>
            {statsQ.updated && (
              <span className="hidden font-mono text-[11px] text-slate-600 sm:inline">
                · {clock(statsQ.updated)}
              </span>
            )}
          </div>
        </div>
      </header>

      {/* Hairline accent under the header */}
      <div
        className="mb-6 h-px w-full bg-gradient-to-r from-sky-400/30 via-white/[0.06] to-transparent"
        aria-hidden="true"
      />

      {error && (
        <div className="mb-5 flex items-start gap-3 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">
          <AlertTriangleIcon size={17} className="mt-0.5 shrink-0 text-red-300" />
          <div>
            <Problem error={error} onKey={keyEntered} />
            {!(error instanceof ApiError) && (
              <>
                {" "}
                <span className="font-mono">{api.base}</span> çalışıyor mu?
                <code className="mx-1.5 rounded bg-black/30 px-1.5 py-0.5 font-mono text-xs text-red-100">
                  uvicorn app.main:app --port 8000
                </code>
                Çalışıyorsa günlüğüne bakın; bu sayfanın adresi de{" "}
                <code className="font-mono text-xs">AEGIS_CORS_ORIGINS</code> içinde olmalı.
              </>
            )}
          </div>
        </div>
      )}

      {!loaded && !error && <p className="py-16 text-center text-sm text-slate-500">Yükleniyor…</p>}

      {/* Not before the first answer: "0 uyarı" would be a claim nobody has checked. */}
      {loaded && (
        <>
          {/* Stat cards */}
          <section className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
            <div className="animate-fade-in-up" style={{ animationDelay: "0ms" }}>
              <StatCard
                label="Toplam Uyarı"
                value={stats?.alerts_total ?? "—"}
                icon={<ActivityIcon size={16} />}
                tone="text-slate-100"
              />
            </div>
            <div className="animate-fade-in-up" style={{ animationDelay: "60ms" }}>
              <StatCard
                label="Yüksek Önem"
                value={stats ? severities.critical + severities.high : "—"}
                icon={<AlertTriangleIcon size={16} />}
                tone="text-red-400"
                hint="önem = kritik, yüksek"
              />
            </div>
            <div className="animate-fade-in-up" style={{ animationDelay: "120ms" }}>
              <StatCard
                label="Açık Uyarılar"
                value={stats?.alerts_open ?? "—"}
                icon={<LayersIcon size={16} />}
                tone="text-sky-400"
                hint="durum = açık"
              />
            </div>
            <div className="animate-fade-in-up" style={{ animationDelay: "180ms" }}>
              <IntegrityBadge check={integrityQ} />
            </div>
          </section>

          {/* Severity distribution */}
          <div className="mb-6 animate-fade-in-up" style={{ animationDelay: "220ms" }}>
            <SeverityChart counts={severities} />
          </div>

          {/* Threat overview (MITRE tactics + top rules) */}
          <div className="mb-6 animate-fade-in-up" style={{ animationDelay: "240ms" }}>
            <ThreatOverview stats={stats} />
          </div>

          {/* Endpoint integrity — TPM 2.0 measured-boot attestation */}
          <div className="mb-6 animate-fade-in-up" style={{ animationDelay: "250ms" }}>
            <AttestationPanel endpoints={attestQ.data ?? []} />
          </div>

          {/* Red Team + ML panels */}
          <div className="mb-6 grid grid-cols-1 gap-6 xl:grid-cols-2">
            <div className="animate-fade-in-up" style={{ animationDelay: "260ms" }}>
              <ScanPanel vulns={vulnsQ.data ?? []} portReports={portsQ.data ?? []} />
            </div>
            <div className="animate-fade-in-up" style={{ animationDelay: "300ms" }}>
              <MlPanel alerts={mlQ.data ?? []} />
            </div>
          </div>

          {/* Agent inventory + auto-response blocklist */}
          <div className="mb-6 grid grid-cols-1 gap-6 xl:grid-cols-2">
            <div className="animate-fade-in-up" style={{ animationDelay: "320ms" }}>
              <AgentsPanel agents={agentsQ.data ?? []} />
            </div>
            <div className="animate-fade-in-up" style={{ animationDelay: "340ms" }}>
              <BlocklistPanel
                blocked={blocklistQ.data ?? []}
                onUnblock={(ip) => change(`${ip} engeli kaldırılamadı.`, () => api.unblockIp(ip))}
              />
            </div>
          </div>

          {/* Tables: one below the other, half of the page is too narrow for the columns of either */}
          <div className="grid grid-cols-1 gap-6">
            <div className="animate-fade-in-up" style={{ animationDelay: "360ms" }}>
              <AlertsTable
                alerts={alertsQ.data ?? []}
                filter={filter}
                onFilter={setFilter}
                onStatusChange={(a, status) =>
                  change(`“${a.title}” uyarısının durumu değiştirilemedi.`, () => api.updateAlertStatus(a.id, status))
                }
                onAssign={(a, assignee) =>
                  change(`“${a.title}” uyarısına kişi atanamadı.`, () => api.updateAlertTriage(a.id, { assignee }))
                }
              />
            </div>
            <div className="animate-fade-in-up" style={{ animationDelay: "400ms" }}>
              <EventsTable events={eventsQ.data ?? []} total={stats?.events_total ?? 0} />
            </div>
          </div>
        </>
      )}

      <footer className="mt-9 flex flex-wrap items-center justify-center gap-x-2 gap-y-1 border-t border-white/[0.05] pt-5 text-center text-xs text-slate-600">
        <span className="font-semibold text-slate-500">Aegis mini-SOC</span>
        <span className="text-slate-700">·</span>
        <span>Mavi + Kırmızı + ML + Kripto</span>
        <span className="text-slate-700">·</span>
        <span className="font-mono">
          {stats?.events_total ?? "—"} olay, {stats?.alerts_total ?? "—"} uyarı
        </span>
      </footer>

      {failure && (
        <div
          role="alert"
          className="fixed inset-x-4 bottom-4 z-50 mx-auto max-w-2xl rounded-xl border border-red-500/40 bg-[#2b1019] px-4 py-3 text-sm text-red-100 shadow-2xl"
        >
          <p className="mb-1 font-semibold">{failure.what}</p>
          <Problem error={failure.error} onKey={keyEntered} />
          <div className="mt-2 flex gap-4 text-xs font-medium text-sky-300">
            <button onClick={retry} className="cursor-pointer hover:underline">
              Yeniden dene
            </button>
            <button onClick={() => setFailure(null)} className="cursor-pointer hover:underline">
              Kapat
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
