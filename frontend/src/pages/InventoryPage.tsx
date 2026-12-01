import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search, X } from "lucide-react";
import { api } from "../api/client";
import { formatResourceType } from "../components/Badges";
import { ScoreBreakdownCard } from "../components/ScoreBreakdownCard";
import { useActiveScan } from "../context/ScanContext";

const RESOURCE_TYPE_OPTIONS = [
  "ec2_instance",
  "ebs_volume",
  "security_group",
  "vpc",
  "subnet",
  "internet_gateway",
  "route_table",
  "iam_user",
  "iam_role",
  "iam_policy",
  "s3_bucket",
  "rds_instance",
  "lambda_function",
] as const;

export function InventoryPage() {
  const { activeScanId } = useActiveScan();
  const [resourceType, setResourceType] = useState("");
  const [publicFilter, setPublicFilter] = useState("");
  const [q, setQ] = useState("");
  const [selectedResourceId, setSelectedResourceId] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ["resources", activeScanId, resourceType, publicFilter, q],
    queryFn: () =>
      api.listResources(activeScanId!, {
        type: resourceType || undefined,
        is_public: publicFilter === "" ? undefined : publicFilter === "true",
        q: q || undefined,
        limit: 100,
      }),
    enabled: Boolean(activeScanId),
  });

  const { data: detail } = useQuery({
    queryKey: ["resource-detail", activeScanId, selectedResourceId],
    queryFn: () => api.getResource(activeScanId!, selectedResourceId!),
    enabled: Boolean(activeScanId && selectedResourceId),
  });

  if (!activeScanId) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-6 text-sm text-slate-400">
        Select or run a scan to browse discovered infrastructure.
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Resource Inventory</h1>
        <p className="text-xs text-slate-400">
          Discovered AWS resources ranked by risk score. Click any row to inspect attributes and
          relationships.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search resource name or ARN/ID..."
            className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by resource type"
          value={resourceType}
          onChange={(e) => setResourceType(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Resource Types</option>
          {RESOURCE_TYPE_OPTIONS.map((t) => (
            <option key={t} value={t}>
              {formatResourceType(t)}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by exposure"
          value={publicFilter}
          onChange={(e) => setPublicFilter(e.target.value)}
          className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Exposure</option>
          <option value="true">Public Only</option>
          <option value="false">Private Only</option>
        </select>
      </div>

      <div className="grid gap-5 lg:grid-cols-12">
        <div
          className={`overflow-hidden rounded-lg border border-slate-800 bg-slate-900/70 ${
            detail ? "lg:col-span-7" : "lg:col-span-12"
          }`}
        >
          {isLoading ? (
            <div className="p-6 text-sm text-slate-400">Loading inventory...</div>
          ) : !data || data.items.length === 0 ? (
            <div className="p-6 text-sm text-slate-400">No matching resources found.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                  <tr>
                    <th className="px-4 py-3 font-medium">Resource</th>
                    <th className="px-4 py-3 font-medium">Type</th>
                    <th className="px-4 py-3 font-medium">Region</th>
                    <th className="px-4 py-3 font-medium">Exposure</th>
                    <th className="px-4 py-3 text-right font-medium">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.items.map((res) => (
                    <tr
                      key={res.id}
                      onClick={() => setSelectedResourceId(res.id)}
                      className={`cursor-pointer transition-colors hover:bg-slate-800/50 ${
                        selectedResourceId === res.id ? "bg-sky-500/10" : ""
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-100">{res.name}</div>
                        <div className="max-w-xs truncate font-mono text-[10px] text-slate-400">
                          {res.resource_uid}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {formatResourceType(res.resource_type)}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">{res.region}</td>
                      <td className="px-4 py-3">
                        {res.is_public ? (
                          <span className="rounded border border-red-500/40 bg-red-500/10 px-2 py-0.5 text-[10px] font-semibold text-red-300">
                            PUBLIC
                          </span>
                        ) : (
                          <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                            PRIVATE
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right font-mono font-bold text-slate-100">
                        {res.risk_score.toFixed(1)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {detail && (
          <div className="space-y-4 rounded-lg border border-slate-800 bg-slate-900/90 p-5 lg:col-span-5">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-slate-100">{detail.name}</h2>
                <div className="break-all font-mono text-[11px] text-slate-400">
                  {detail.resource_uid}
                </div>
              </div>
              <button
                type="button"
                aria-label="Close resource drawer"
                onClick={() => setSelectedResourceId(null)}
                className="text-slate-400 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <ScoreBreakdownCard
              breakdown={detail.score_breakdown}
              title={`Resource Risk (${detail.risk_score.toFixed(1)} / 100)`}
            />

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                Graph Relationships ({detail.relationships.length})
              </h3>
              <div className="max-h-48 space-y-1.5 overflow-y-auto">
                {detail.relationships.map((rel) => (
                  <div
                    key={rel.id}
                    className="rounded border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span
                        className={`font-mono text-[11px] font-semibold ${
                          rel.is_exploitable ? "text-red-300" : "text-slate-300"
                        }`}
                      >
                        {rel.direction === "outgoing" ? "->" : "<-"} {rel.relationship_type}
                      </span>
                      <span className="text-[10px] uppercase text-slate-400">
                        {rel.condition_status}
                      </span>
                    </div>
                    <div className="mt-0.5 text-slate-300">
                      {rel.neighbor_name} ({formatResourceType(rel.neighbor_type)})
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                Normalized Attributes
              </h3>
              <pre className="max-h-60 overflow-auto rounded border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
                {JSON.stringify(detail.attributes, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
