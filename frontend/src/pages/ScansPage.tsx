import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRightLeft, Play } from "lucide-react";
import { api, ApiError } from "../api/client";
import { SeverityBadge } from "../components/Badges";
import { useAuth } from "../context/AuthContext";
import { useActiveScan } from "../context/ScanContext";

export function ScansPage() {
  const { user } = useAuth();
  const { scans, environments, activeScanId, setActiveScanId } = useActiveScan();
  const queryClient = useQueryClient();

  const [baselineId, setBaselineId] = useState<string>("");
  const [targetId, setTargetId] = useState<string>("");
  const [scanError, setScanError] = useState<string | null>(null);

  const envNameById = new Map(environments.map((e) => [e.id, e.name]));
  const canTrigger = user?.role === "admin" || user?.role === "analyst";

  const triggerScan = useMutation({
    mutationFn: (envId: string) => api.triggerScan(envId),
    onSuccess: (scan) => {
      setScanError(null);
      setActiveScanId(scan.id);
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      void queryClient.invalidateQueries({ queryKey: ["trends"] });
    },
    onError: (err) => {
      setScanError(err instanceof ApiError ? err.message : "Scan failed.");
    },
  });

  const { data: comparison, isLoading: loadingCompare } = useQuery({
    queryKey: ["scan-compare", baselineId, targetId],
    queryFn: () => api.compareScans(baselineId, targetId),
    enabled: Boolean(baselineId && targetId && baselineId !== targetId),
  });

  const completedScans = scans.filter(
    (s) => s.status === "completed" || s.status === "completed_with_warnings"
  );

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Scans & Environment Comparison</h1>
        <p className="text-xs text-slate-400">
          Trigger synthetic Demo or read-only AWS scans and compare posture changes side by side.
        </p>
      </div>

      {scanError && (
        <div
          role="alert"
          className="rounded-md border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-300"
        >
          {scanError}
        </div>
      )}

      {/* Environments */}
      <div className="grid gap-4 md:grid-cols-2">
        {environments.map((env) => (
          <div
            key={env.id}
            className="flex items-center justify-between gap-4 rounded-lg border border-slate-800 bg-slate-900/80 p-4"
          >
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-100">{env.name}</h2>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sky-300">
                  {env.mode}
                </span>
              </div>
              <div className="mt-1 text-xs text-slate-400">
                Regions: {env.regions.join(", ")}
                {env.demo_scenario ? ` | Scenario: ${env.demo_scenario}` : ""}
              </div>
            </div>
            {canTrigger && (
              <button
                type="button"
                disabled={triggerScan.isPending}
                onClick={() => triggerScan.mutate(env.id)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                Run Scan
              </button>
            )}
          </div>
        ))}
      </div>

      {/* Side-by-side Comparison */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
        <div className="mb-4 flex items-center gap-2">
          <ArrowRightLeft className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-slate-100">Compare Two Scans</h2>
        </div>

        <div className="mb-4 grid gap-3 md:grid-cols-2">
          <div>
            <label htmlFor="baseline-scan" className="mb-1 block text-xs text-slate-400">
              Baseline Scan
            </label>
            <select
              id="baseline-scan"
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select baseline scan...</option>
              {completedScans.map((s) => (
                <option key={s.id} value={s.id}>
                  {envNameById.get(s.environment_id)} (Score: {s.posture_score ?? "N/A"}) -{" "}
                  {new Date(s.started_at).toLocaleString()}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="target-scan" className="mb-1 block text-xs text-slate-400">
              Target Scan
            </label>
            <select
              id="target-scan"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select target scan...</option>
              {completedScans.map((s) => (
                <option key={s.id} value={s.id}>
                  {envNameById.get(s.environment_id)} (Score: {s.posture_score ?? "N/A"}) -{" "}
                  {new Date(s.started_at).toLocaleString()}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loadingCompare && <div className="text-xs text-slate-400">Comparing scans...</div>}

        {comparison && (
          <div className="space-y-4 border-t border-slate-800 pt-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
                <div className="text-xs text-slate-400">Posture Score Delta</div>
                <div
                  className={`mt-1 font-mono text-lg font-bold ${
                    (comparison.posture_score_delta ?? 0) >= 0
                      ? "text-emerald-400"
                      : "text-red-400"
                  }`}
                >
                  {comparison.posture_score_delta !== null
                    ? `${comparison.posture_score_delta >= 0 ? "+" : ""}${comparison.posture_score_delta.toFixed(1)}`
                    : "N/A"}
                </div>
              </div>

              <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
                <div className="text-xs text-slate-400">Attack Path Delta</div>
                <div
                  className={`mt-1 font-mono text-lg font-bold ${
                    comparison.attack_path_delta <= 0 ? "text-emerald-400" : "text-red-400"
                  }`}
                >
                  {comparison.attack_path_delta > 0
                    ? `+${comparison.attack_path_delta}`
                    : comparison.attack_path_delta}
                </div>
              </div>

              <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
                <div className="text-xs text-slate-400">Findings Diff</div>
                <div className="mt-1 font-mono text-xs text-slate-200">
                  <span className="text-emerald-400">
                    -{comparison.resolved_findings.length} resolved
                  </span>{" "}
                  /{" "}
                  <span className="text-red-400">+{comparison.new_findings.length} new</span>
                </div>
              </div>
            </div>

            {comparison.eliminated_attack_paths.length > 0 && (
              <div>
                <h3 className="mb-2 text-xs font-semibold text-emerald-300">
                  Eliminated Attack Paths ({comparison.eliminated_attack_paths.length})
                </h3>
                <div className="space-y-1.5">
                  {comparison.eliminated_attack_paths.map((p) => (
                    <div
                      key={p.path_hash}
                      className="flex items-center justify-between rounded border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 text-xs"
                    >
                      <span className="text-slate-200">{p.title}</span>
                      <SeverityBadge severity={p.severity} />
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Scan History Table */}
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/80">
        <div className="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-slate-200">
          Recent Scans ({scans.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
              <tr>
                <th className="px-4 py-2.5 font-medium">Environment</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Started</th>
                <th className="px-4 py-2.5 text-right font-medium">Resources</th>
                <th className="px-4 py-2.5 text-right font-medium">Crit / High</th>
                <th className="px-4 py-2.5 text-right font-medium">Paths</th>
                <th className="px-4 py-2.5 text-right font-medium">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {scans.map((s) => (
                <tr
                  key={s.id}
                  onClick={() => setActiveScanId(s.id)}
                  className={`cursor-pointer hover:bg-slate-800/40 ${
                    s.id === activeScanId ? "bg-sky-500/10" : ""
                  }`}
                >
                  <td className="px-4 py-2.5 font-medium text-slate-100">
                    {envNameById.get(s.environment_id) || s.environment_id}
                  </td>
                  <td className="px-4 py-2.5 capitalize text-slate-300">
                    {s.status.replace("_", " ")}
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">
                    {new Date(s.started_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono">{s.total_resources}</td>
                  <td className="px-4 py-2.5 text-right font-mono">
                    <span className="text-red-400">{s.critical_count}</span> /{" "}
                    <span className="text-orange-400">{s.high_count}</span>
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono">{s.attack_path_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono font-bold">
                    {s.posture_score !== null ? s.posture_score.toFixed(1) : "N/A"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
