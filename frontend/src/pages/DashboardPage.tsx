import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, GitFork, Play, Server, ShieldAlert, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import {
  ConfidenceBadge,
  formatResourceType,
  GradeBadge,
  SeverityBadge,
} from "../components/Badges";
import { ScoreBreakdownCard } from "../components/ScoreBreakdownCard";
import { useActiveScan } from "../context/ScanContext";

const SEV_COLORS: Record<string, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#38bdf8",
  Info: "#64748b",
};

export function DashboardPage() {
  const { activeScanId, setActiveScanId, environments } = useActiveScan();
  const queryClient = useQueryClient();

  const { data: summary, isLoading } = useQuery({
    queryKey: ["dashboard", activeScanId],
    queryFn: () => api.getDashboardSummary(activeScanId),
  });

  const { data: trends } = useQuery({
    queryKey: ["trends"],
    queryFn: () => api.getDashboardTrends(undefined, 15),
  });

  const triggerEnvScan = useMutation({
    mutationFn: (envId: string) => api.triggerScan(envId),
    onSuccess: (scan) => {
      setActiveScanId(scan.id);
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      void queryClient.invalidateQueries({ queryKey: ["trends"] });
    },
  });

  if (isLoading) {
    return <div className="text-sm text-slate-400">Loading security posture overview...</div>;
  }

  if (!summary || !summary.scan) {
    return (
      <div className="mx-auto max-w-2xl rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center">
        <ShieldCheck className="mx-auto mb-3 h-10 w-10 text-sky-400" />
        <h2 className="mb-2 text-lg font-semibold text-slate-100">No Security Scans Yet</h2>
        <p className="mb-6 text-sm text-slate-400">
          Launch an offline synthetic AWS Demo scan to explore IAM/network detection rules,
          attack-path graphs, risk scoring, and advisory remediation without AWS credentials.
        </p>
        <div className="flex flex-wrap justify-center gap-3">
          {environments.map((env) => (
            <button
              key={env.id}
              type="button"
              disabled={triggerEnvScan.isPending}
              onClick={() => triggerEnvScan.mutate(env.id)}
              className="inline-flex items-center gap-2 rounded-md bg-sky-600 px-4 py-2 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              <Play className="h-4 w-4" />
              Scan {env.name}
            </button>
          ))}
        </div>
      </div>
    );
  }

  const totalFindings =
    summary.findings_by_severity.critical +
    summary.findings_by_severity.high +
    summary.findings_by_severity.medium +
    summary.findings_by_severity.low +
    summary.findings_by_severity.informational;

  const severityChartData = [
    { name: "Critical", count: summary.findings_by_severity.critical },
    { name: "High", count: summary.findings_by_severity.high },
    { name: "Medium", count: summary.findings_by_severity.medium },
    { name: "Low", count: summary.findings_by_severity.low },
    { name: "Info", count: summary.findings_by_severity.informational },
  ];

  const trendChartData = (trends?.points ?? []).map((pt, idx) => ({
    label: `#${idx + 1} ${new Date(pt.started_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`,
    posture: pt.posture_score ?? 0,
    paths: pt.attack_path_count,
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Security Posture Overview</h1>
          <p className="text-xs text-slate-400">
            Environment: <span className="font-medium text-slate-200">{summary.environment_name}</span>{" "}
            | Scanned {new Date(summary.scan.started_at).toLocaleString()}
          </p>
        </div>
        <Link
          to="/attack-paths"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          Open Attack Graph
          <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>

      {/* KPI Row */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-4">
          <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
            <span>Posture Score</span>
            <GradeBadge grade={summary.posture_grade} />
          </div>
          <div className="font-mono text-2xl font-bold text-slate-100">
            {summary.posture_score !== null ? `${summary.posture_score.toFixed(1)}` : "N/A"}
            <span className="text-sm font-normal text-slate-400"> / 100</span>
          </div>
          <div className="mt-1 text-xs text-slate-400">100 = hardened baseline</div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-4">
          <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
            <span>Discovered Resources</span>
            <Server className="h-4 w-4 text-sky-400" />
          </div>
          <div className="font-mono text-2xl font-bold text-slate-100">
            {summary.total_resources}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.public_resource_count} publicly flagged across{" "}
            {Object.keys(summary.resources_by_type).length} AWS types
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-4">
          <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
            <span>Security Findings</span>
            <ShieldAlert className="h-4 w-4 text-orange-400" />
          </div>
          <div className="font-mono text-2xl font-bold text-slate-100">{totalFindings}</div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.confirmed_finding_count} confirmed | {summary.potential_finding_count} potential
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-4">
          <div className="mb-2 flex items-center justify-between text-xs text-slate-400">
            <span>Attack Paths</span>
            <GitFork className="h-4 w-4 text-red-400" />
          </div>
          <div className="font-mono text-2xl font-bold text-slate-100">
            {summary.scan.attack_path_count}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.critical_attack_paths.filter((p) => p.severity === "critical").length} critical
            top paths
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
          <h2 className="mb-4 text-sm font-semibold text-slate-200">Findings by Severity</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {severityChartData.map((entry) => (
                    <Cell key={entry.name} fill={SEV_COLORS[entry.name]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
          <h2 className="mb-4 text-sm font-semibold text-slate-200">
            Security Posture & Attack Path Trend
          </h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={12} domain={[0, 100]} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    fontSize: "12px",
                  }}
                />
                <Line
                  type="monotone"
                  dataKey="posture"
                  name="Posture Score"
                  stroke="#38bdf8"
                  strokeWidth={2}
                  dot={{ r: 3 }}
                />
                <Line
                  type="monotone"
                  dataKey="paths"
                  name="Attack Paths"
                  stroke="#ef4444"
                  strokeWidth={2}
                  dot={{ r: 3 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Critical Attack Paths & Most Vulnerable Resources */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Top Exploitable Attack Paths</h2>
            <Link to="/attack-paths" className="text-xs text-sky-400 hover:underline">
              View all
            </Link>
          </div>
          {summary.critical_attack_paths.length === 0 ? (
            <p className="text-sm text-emerald-400">
              No exploitable attack paths detected in this scan.
            </p>
          ) : (
            <div className="space-y-3">
              {summary.critical_attack_paths.map((path) => (
                <Link
                  key={path.id}
                  to={`/attack-paths?pathId=${path.id}`}
                  className="block rounded-md border border-slate-800 bg-slate-950/60 p-3 transition-colors hover:border-slate-700"
                >
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={path.severity} />
                      <ConfidenceBadge confidence={path.confidence} />
                    </div>
                    <span className="font-mono text-xs font-semibold text-slate-200">
                      Risk {path.risk_score.toFixed(1)} | {path.hop_count} hop
                      {path.hop_count === 1 ? "" : "s"}
                    </span>
                  </div>
                  <div className="text-xs font-medium text-slate-100">{path.title}</div>
                </Link>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Most Vulnerable Resources</h2>
            <Link to="/inventory" className="text-xs text-sky-400 hover:underline">
              Full inventory
            </Link>
          </div>
          {summary.top_vulnerable_resources.length === 0 ? (
            <p className="text-sm text-emerald-400">All discovered resources have risk score 0.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="pb-2 font-medium">Resource</th>
                    <th className="pb-2 font-medium">Type</th>
                    <th className="pb-2 text-right font-medium">Findings</th>
                    <th className="pb-2 text-right font-medium">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {summary.top_vulnerable_resources.map((res) => (
                    <tr key={res.id}>
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-slate-100">{res.name}</div>
                        <div className="font-mono text-[10px] text-slate-400">{res.region}</div>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300">
                        {formatResourceType(res.resource_type)}
                      </td>
                      <td className="py-2.5 text-right font-mono text-slate-300">
                        {res.finding_count}
                      </td>
                      <td className="py-2.5 text-right font-mono font-bold text-red-300">
                        {res.risk_score.toFixed(1)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Posture Formula Breakdown */}
      <ScoreBreakdownCard
        breakdown={summary.posture_breakdown}
        title="Environment Posture Score Breakdown"
      />
    </div>
  );
}
