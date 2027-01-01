import { SEVERITIES } from "../summary";
import { SEVERITY_LABEL } from "./badges";
import { BarsIcon } from "./icons";

const COLORS: Record<string, string> = {
  critical: "bg-fuchsia-600",
  high: "bg-red-500",
  medium: "bg-amber-500",
  low: "bg-slate-500",
  other: "bg-slate-300",
};

// Shows the severity distribution of all alerts as a horizontal stacked bar.
export function SeverityChart({ counts }: { counts: Record<string, number> }) {
  const shown = counts.other > 0 ? [...SEVERITIES, "other"] : SEVERITIES;
  const total = shown.reduce((sum, s) => sum + counts[s], 0);

  return (
    <div className="panel p-5">
      <div className="mb-3 flex items-center justify-between">
        <span className="panel-title">
          <span className="icon-slot h-7 w-7 bg-white/[0.04] text-slate-300 ring-1 ring-white/[0.06]">
            <BarsIcon size={15} />
          </span>
          Önem Dağılımı
        </span>
        <span className="font-mono text-xs text-slate-500">{total} uyarı</span>
      </div>
      <div className="flex h-2.5 w-full gap-0.5 overflow-hidden rounded-full bg-white/[0.04]">
        {shown.map((s) =>
          counts[s] > 0 ? (
            <div
              key={s}
              className={`${COLORS[s]} min-w-1 transition-all duration-500`}
              style={{ width: `${(counts[s] / total) * 100}%` }}
            />
          ) : null,
        )}
      </div>
      <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-xs">
        {shown.map((s) => (
          <span key={s} className="flex items-center gap-1.5 text-slate-400">
            <span className={`h-2 w-2 rounded-full ${COLORS[s]}`} />
            <span>{SEVERITY_LABEL[s]}</span>
            <span className="font-mono font-semibold text-slate-200">{counts[s]}</span>
          </span>
        ))}
      </div>
    </div>
  );
}
