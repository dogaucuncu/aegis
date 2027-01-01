import { LIST_LIMIT, PORT_REPORT_LIMIT } from "../api";
import type { AegisEvent, Alert } from "../api";
import { countUpTo, openPorts } from "../summary";
import { ago } from "../time";
import { SeverityBadge } from "./badges";
import { CrosshairIcon } from "./icons";

interface Props {
  vulns: Alert[];
  portReports: AegisEvent[];
}

// Red Team view: open ports from the scanner (telemetry) + web vulnerabilities (alerts).
export function ScanPanel({ vulns, portReports }: Props) {
  const ports = openPorts(portReports);
  return (
    <div className="panel">
      <div className="panel-header">
        <span className="panel-title">
          <span className="icon-slot h-7 w-7 bg-rose-500/10 text-rose-300 ring-1 ring-rose-400/20">
            <CrosshairIcon size={15} />
          </span>
          Tarama &amp; Varlıklar
        </span>
      </div>
      <div className="grid grid-cols-1 gap-5 p-5 sm:grid-cols-2">
        <div>
          <div className="mb-2.5 text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400">
            Açık Portlar ({countUpTo(PORT_REPORT_LIMIT, portReports.length, ports.length)})
          </div>
          <ul className="max-h-56 space-y-1.5 overflow-auto text-sm">
            {ports.length === 0 && <li className="text-slate-600">—</li>}
            {ports.map((p) => (
              <li key={p.address} className="font-mono text-emerald-300">
                {p.address} <span className="text-slate-500">{p.service}</span>{" "}
                <span className="text-xs text-slate-600">{ago(p.seen)}</span>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <div className="mb-2.5 text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-400">
            Web Zafiyetleri ({countUpTo(LIST_LIMIT, vulns.length)})
          </div>
          <ul className="max-h-56 space-y-2 overflow-auto text-sm">
            {vulns.length === 0 && <li className="text-slate-600">—</li>}
            {vulns.map((a) => (
              <li key={a.id} className="flex items-center gap-2">
                <SeverityBadge severity={a.severity} />
                <span className="text-slate-200">{a.title}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
