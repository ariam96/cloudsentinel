import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type EdgeMouseHandler,
  type NodeMouseHandler,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { AlertCircle, CheckCircle2, ExternalLink, Layers, X } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { ConfidenceBadge, formatResourceType, SeverityBadge } from "../components/Badges";
import { ResourceGraphNode } from "../components/ResourceGraphNode";
import { ScoreBreakdownCard } from "../components/ScoreBreakdownCard";
import { useActiveScan } from "../context/ScanContext";
import type { GraphEdgeData, GraphNodeData } from "../types/api";
import { layoutScanGraph, type ResourceFlowEdge, type ResourceFlowNode } from "../utils/graphLayout";

const NODE_TYPES = { resourceNode: ResourceGraphNode };

export function AttackPathsPage() {
  const { activeScanId } = useActiveScan();
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedPathId = searchParams.get("pathId") || undefined;

  const [graphMode, setGraphMode] = useState<"attack_paths" | "full_topology">("attack_paths");
  const [minSeverity, setMinSeverity] = useState<string>("");
  const [selectedNode, setSelectedNode] = useState<GraphNodeData | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdgeData | null>(null);

  const { data: pathsResp, isLoading: loadingPaths } = useQuery({
    queryKey: ["attack-paths", activeScanId, minSeverity],
    queryFn: () =>
      api.listAttackPaths(activeScanId!, {
        min_severity: minSeverity || undefined,
      }),
    enabled: Boolean(activeScanId),
  });

  const { data: graphData, isLoading: loadingGraph } = useQuery({
    queryKey: ["scan-graph", activeScanId, graphMode, selectedPathId],
    queryFn: () => api.getScanGraph(activeScanId!, graphMode, selectedPathId),
    enabled: Boolean(activeScanId),
  });

  const { data: pathDetail } = useQuery({
    queryKey: ["attack-path-detail", selectedPathId],
    queryFn: () => api.getAttackPath(selectedPathId!),
    enabled: Boolean(selectedPathId),
  });

  const { nodes, edges } = useMemo(() => {
    if (!graphData) return { nodes: [], edges: [] };
    return layoutScanGraph(graphData);
  }, [graphData]);

  const handleSelectPath = (pathId: string | undefined) => {
    setSelectedNode(null);
    setSelectedEdge(null);
    if (pathId) {
      setSearchParams({ pathId });
    } else {
      setSearchParams({});
    }
  };

  const handleNodeClick: NodeMouseHandler<ResourceFlowNode> = (_evt, node) => {
    setSelectedEdge(null);
    setSelectedNode(node.data.graphNode);
  };

  const handleEdgeClick: EdgeMouseHandler<ResourceFlowEdge> = (_evt, edge) => {
    setSelectedNode(null);
    if (edge.data?.graphEdge) {
      setSelectedEdge(edge.data.graphEdge);
    }
  };

  if (!activeScanId) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-6 text-sm text-slate-400">
        Select or run a scan to inspect attack paths.
      </div>
    );
  }

  const paths = pathsResp?.items ?? [];

  return (
    <div className="flex h-[calc(100vh-8.5rem)] flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Attack Path Graph Explorer</h1>
          <p className="text-xs text-slate-400">
            Explicitly conditioned transitions from exposed entry points to high-value assets.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label="Filter attack paths by minimum severity"
            value={minSeverity}
            onChange={(e) => setMinSeverity(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical Only</option>
            <option value="high">High & Critical</option>
            <option value="medium">Medium+</option>
          </select>

          <div className="inline-flex rounded-md border border-slate-700 bg-slate-900 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setGraphMode("attack_paths")}
              className={`rounded px-2.5 py-1 font-medium ${
                graphMode === "attack_paths"
                  ? "bg-sky-600 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Attack Paths
            </button>
            <button
              type="button"
              onClick={() => setGraphMode("full_topology")}
              className={`inline-flex items-center gap-1 rounded px-2.5 py-1 font-medium ${
                graphMode === "full_topology"
                  ? "bg-sky-600 text-white"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Layers className="h-3.5 w-3.5" />
              Full Topology
            </button>
          </div>
        </div>
      </div>

      <div className="grid min-h-0 flex-1 gap-4 lg:grid-cols-12">
        {/* Left ranked attack-path sidebar */}
        <div className="flex min-h-0 flex-col rounded-lg border border-slate-800 bg-slate-900/70 lg:col-span-3">
          <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2.5">
            <span className="text-xs font-semibold text-slate-200">
              Paths ({paths.length})
            </span>
            {selectedPathId && (
              <button
                type="button"
                onClick={() => handleSelectPath(undefined)}
                className="text-[11px] text-sky-400 hover:underline"
              >
                Clear highlight
              </button>
            )}
          </div>
          <div className="flex-1 space-y-2 overflow-y-auto p-2.5">
            {loadingPaths ? (
              <div className="text-xs text-slate-400">Loading paths...</div>
            ) : paths.length === 0 ? (
              <div className="rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3 text-xs text-emerald-300">
                No exploitable attack paths found for this filter.
              </div>
            ) : (
              paths.map((p) => {
                const isSelected = p.id === selectedPathId;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => handleSelectPath(p.id)}
                    className={`w-full rounded-md border p-2.5 text-left transition-colors ${
                      isSelected
                        ? "border-sky-500 bg-sky-500/10"
                        : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                    }`}
                  >
                    <div className="mb-1 flex items-center justify-between gap-1">
                      <SeverityBadge severity={p.severity} />
                      <span className="font-mono text-[11px] font-semibold text-slate-300">
                        {p.risk_score.toFixed(1)}
                      </span>
                    </div>
                    <div className="text-xs font-medium text-slate-100">{p.title}</div>
                    <div className="mt-1 flex items-center justify-between text-[10px] text-slate-400">
                      <span>{p.hop_count} hop(s)</span>
                      <span className="capitalize">{p.confidence}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Center React Flow graph canvas */}
        <div
          className={`relative min-h-[380px] overflow-hidden rounded-lg border border-slate-800 bg-slate-950 ${
            pathDetail || selectedNode || selectedEdge ? "lg:col-span-6" : "lg:col-span-9"
          }`}
        >
          {loadingGraph ? (
            <div className="flex h-full items-center justify-center text-sm text-slate-400">
              Computing graph layout...
            </div>
          ) : nodes.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center p-6 text-center">
              <CheckCircle2 className="mb-2 h-8 w-8 text-emerald-400" />
              <div className="text-sm font-medium text-slate-200">
                No attack-path nodes to render
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Switch to Full Topology mode to inspect discovered infrastructure relationships.
              </p>
            </div>
          ) : (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={NODE_TYPES}
              onNodeClick={handleNodeClick}
              onEdgeClick={handleEdgeClick}
              fitView
              fitViewOptions={{ padding: 0.2 }}
              proOptions={{ hideAttribution: true }}
            >
              <Background color="#1e293b" gap={20} />
              <Controls />
              <MiniMap nodeColor="#334155" maskColor="rgba(2, 6, 23, 0.7)" />
            </ReactFlow>
          )}
        </div>

        {/* Right detail inspector drawer (Path steps / Node / Edge evidence) */}
        {(pathDetail || selectedNode || selectedEdge) && (
          <div className="flex min-h-0 flex-col rounded-lg border border-slate-800 bg-slate-900/90 lg:col-span-3">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                {selectedNode
                  ? "Node Details"
                  : selectedEdge
                    ? "Transition Evidence"
                    : "Attack Path Analysis"}
              </h2>
              <button
                type="button"
                aria-label="Close inspector"
                onClick={() => {
                  setSelectedNode(null);
                  setSelectedEdge(null);
                  if (!selectedNode && !selectedEdge) handleSelectPath(undefined);
                }}
                className="text-slate-400 hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-4 overflow-y-auto p-4 text-xs">
              {selectedNode ? (
                <>
                  <div>
                    <div className="text-sm font-semibold text-slate-100">{selectedNode.label}</div>
                    <div className="mt-0.5 break-all font-mono text-[11px] text-slate-400">
                      {selectedNode.resource_uid}
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="rounded border border-slate-800 bg-slate-950 p-2">
                      <div className="text-[10px] text-slate-400">Type</div>
                      <div className="font-medium text-slate-200">
                        {formatResourceType(selectedNode.resource_type)}
                      </div>
                    </div>
                    <div className="rounded border border-slate-800 bg-slate-950 p-2">
                      <div className="text-[10px] text-slate-400">Risk Score</div>
                      <div className="font-mono font-semibold text-slate-100">
                        {selectedNode.risk_score.toFixed(1)}
                      </div>
                    </div>
                  </div>
                </>
              ) : selectedEdge ? (
                <>
                  <div className="font-semibold text-slate-100">{selectedEdge.label}</div>
                  <div className="text-slate-300">
                    Condition status:{" "}
                    <span className="font-mono uppercase text-amber-300">
                      {selectedEdge.condition_status}
                    </span>
                  </div>
                  {typeof selectedEdge.metadata.explanation === "string" && (
                    <p className="leading-relaxed text-slate-300">
                      {selectedEdge.metadata.explanation}
                    </p>
                  )}
                  <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300">
                    {JSON.stringify(selectedEdge.metadata, null, 2)}
                  </pre>
                </>
              ) : (
                pathDetail && (
                  <>
                    <div>
                      <div className="mb-2 flex items-center gap-2">
                        <SeverityBadge severity={pathDetail.severity} />
                        <ConfidenceBadge confidence={pathDetail.confidence} />
                      </div>
                      <h3 className="text-sm font-semibold text-slate-100">{pathDetail.title}</h3>
                    </div>

                    <div className="space-y-2.5">
                      <div className="font-semibold text-slate-300">
                        Exploitable Chain ({pathDetail.steps.length} step
                        {pathDetail.steps.length === 1 ? "" : "s"})
                      </div>
                      {pathDetail.steps.map((step) => (
                        <div
                          key={step.order}
                          className="rounded-md border border-slate-800 bg-slate-950/80 p-3"
                        >
                          <div className="mb-1 flex items-center justify-between">
                            <span className="font-mono text-[11px] font-bold text-sky-400">
                              STEP {step.order}: {step.edge_type}
                            </span>
                            {step.condition.explicit_deny_checked && (
                              <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300">
                                Deny checked
                              </span>
                            )}
                          </div>
                          <p className="mb-2 leading-relaxed text-slate-300">{step.explanation}</p>
                          {step.condition.caveats.length > 0 && (
                            <div className="mb-2 flex items-start gap-1.5 rounded bg-amber-500/10 p-2 text-[11px] text-amber-200">
                              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                              <span>{step.condition.caveats.join(" ")}</span>
                            </div>
                          )}
                          <details className="text-[11px] text-slate-400">
                            <summary className="cursor-pointer hover:text-slate-200">
                              Inspect transition evidence
                            </summary>
                            <pre className="mt-1.5 overflow-x-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-300">
                              {JSON.stringify(step.condition.evidence, null, 2)}
                            </pre>
                          </details>
                        </div>
                      ))}
                    </div>

                    {pathDetail.finding_ids.length > 0 && (
                      <div>
                        <div className="mb-1.5 font-semibold text-slate-300">
                          Linked Findings ({pathDetail.finding_ids.length})
                        </div>
                        <div className="space-y-1">
                          {pathDetail.finding_ids.map((fid) => (
                            <Link
                              key={fid}
                              to={`/findings/${fid}`}
                              className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-sky-400 hover:border-slate-700"
                            >
                              <span className="truncate font-mono text-[11px]">{fid}</span>
                              <ExternalLink className="h-3 w-3 shrink-0" />
                            </Link>
                          ))}
                        </div>
                      </div>
                    )}

                    <ScoreBreakdownCard
                      breakdown={pathDetail.score_breakdown}
                      title="Path Risk Breakdown"
                    />
                  </>
                )
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
