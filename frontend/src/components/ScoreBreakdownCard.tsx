import type { ScoreBreakdown } from "../types/api";

export function ScoreBreakdownCard({
  breakdown,
  title = "Score Breakdown",
}: {
  breakdown: ScoreBreakdown | Record<string, never>;
  title?: string;
}) {
  if (!("components" in breakdown) || !Array.isArray(breakdown.components)) {
    return null;
  }

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-4">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
        <span className="font-mono text-xs text-slate-400">
          formula v{breakdown.formula_version}
        </span>
      </div>
      <div className="space-y-2">
        {breakdown.components.map((comp) => (
          <div
            key={comp.factor}
            className="flex items-start justify-between gap-3 border-b border-slate-800/80 pb-2 text-xs last:border-none last:pb-0"
          >
            <div>
              <div className="font-mono font-medium text-slate-200">{comp.factor}</div>
              <div className="text-slate-400">{comp.detail}</div>
            </div>
            <span className="shrink-0 font-mono font-semibold text-slate-100">
              {comp.value > 0 ? `+${comp.value}` : comp.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
