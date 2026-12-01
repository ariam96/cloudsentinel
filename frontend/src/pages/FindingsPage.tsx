import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import {
  ConfidenceBadge,
  formatResourceType,
  SeverityBadge,
  StatusBadge,
} from "../components/Badges";
import { useActiveScan } from "../context/ScanContext";

export function FindingsPage() {
  const { activeScanId } = useActiveScan();
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [confidence, setConfidence] = useState("");
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");

  const { data, isLoading } = useQuery({
    queryKey: ["findings", activeScanId, severity, category, confidence, status, q],
    queryFn: () =>
      api.listFindings(activeScanId!, {
        severity: severity || undefined,
        category: category || undefined,
        confidence: confidence || undefined,
        status: status || undefined,
        q: q || undefined,
        limit: 100,
      }),
    enabled: Boolean(activeScanId),
  });

  if (!activeScanId) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-6 text-sm text-slate-400">
        Select or run a scan to explore security findings.
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Security Findings</h1>
        <p className="text-xs text-slate-400">
          Deterministic IAM, network, storage, database, and compute detections with evidence and
          advisory remediation.
        </p>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search rule ID, title, or resource..."
            className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="informational">Informational</option>
        </select>

        <select
          aria-label="Filter by category"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Categories</option>
          <option value="iam">IAM</option>
          <option value="network">Network</option>
          <option value="storage">Storage</option>
          <option value="database">Database</option>
          <option value="compute">Compute</option>
          <option value="serverless">Serverless</option>
        </select>

        <select
          aria-label="Filter by confidence"
          value={confidence}
          onChange={(e) => setConfidence(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Confidence</option>
          <option value="confirmed">Confirmed</option>
          <option value="potential">Potential</option>
        </select>

        <select
          aria-label="Filter by status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False Positive</option>
        </select>
      </div>

      {/* Findings Table */}
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900/70">
        {isLoading ? (
          <div className="p-6 text-sm text-slate-400">Loading findings...</div>
        ) : !data || data.items.length === 0 ? (
          <div className="p-6 text-sm text-slate-400">No findings match the active filters.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Rule</th>
                  <th className="px-4 py-3 font-medium">Finding</th>
                  <th className="px-4 py-3 font-medium">Resource</th>
                  <th className="px-4 py-3 font-medium">Confidence</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.items.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{f.rule_id}</td>
                    <td className="px-4 py-3">
                      <Link
                        to={`/findings/${f.id}`}
                        className="font-medium text-sky-400 hover:underline"
                      >
                        {f.title}
                      </Link>
                    </td>
                    <td className="px-4 py-3">
                      <div className="text-slate-200">{f.resource.name}</div>
                      <div className="text-[10px] text-slate-400">
                        {formatResourceType(f.resource.resource_type)} | {f.resource.region}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <ConfidenceBadge confidence={f.confidence} />
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={f.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
