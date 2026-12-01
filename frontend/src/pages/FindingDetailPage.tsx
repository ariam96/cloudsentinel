import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, BookOpen, Code2 } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import {
  ConfidenceBadge,
  formatResourceType,
  SeverityBadge,
  StatusBadge,
} from "../components/Badges";
import { RemediationPanel } from "../components/RemediationPanel";
import { useAuth } from "../context/AuthContext";
import type { FindingStatus } from "../types/api";

export function FindingDetailPage() {
  const { findingId } = useParams<{ findingId: string }>();
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const { data: finding, isLoading } = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => api.getFinding(findingId!),
    enabled: Boolean(findingId),
  });

  const updateStatus = useMutation({
    mutationFn: (status: FindingStatus) => api.updateFindingStatus(findingId!, status),
    onSuccess: (updated) => {
      queryClient.setQueryData(["finding", findingId], updated);
      void queryClient.invalidateQueries({ queryKey: ["findings"] });
    },
  });

  const canTriage = user?.role === "admin" || user?.role === "analyst";

  if (isLoading) {
    return <div className="text-sm text-slate-400">Loading finding details...</div>;
  }

  if (!finding) {
    return <div className="text-sm text-red-400">Finding not found.</div>;
  }

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <Link
        to="/findings"
        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-100"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        Back to Findings
      </Link>

      <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-6">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <ConfidenceBadge confidence={finding.confidence} />
            <StatusBadge status={finding.status} />
            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
              {finding.rule_id}
            </span>
          </div>

          {canTriage && (
            <div className="flex items-center gap-2">
              <label htmlFor="finding-status" className="text-xs text-slate-400">
                Triage Status
              </label>
              <select
                id="finding-status"
                value={finding.status}
                disabled={updateStatus.isPending}
                onChange={(e) => updateStatus.mutate(e.target.value as FindingStatus)}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100"
              >
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="resolved">Resolved</option>
                <option value="false_positive">False Positive</option>
              </select>
            </div>
          )}
        </div>

        <h1 className="mb-2 text-lg font-bold text-slate-100">{finding.title}</h1>
        <div className="mb-4 text-xs text-slate-400">
          Affected Resource:{" "}
          <span className="font-medium text-slate-200">{finding.resource.name}</span> (
          {formatResourceType(finding.resource.resource_type)} |{" "}
          <code className="text-slate-300">{finding.resource.resource_uid}</code> |{" "}
          {finding.resource.region})
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded-md border border-slate-800 bg-slate-950/70 p-4">
            <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">
              Reason for Detection
            </div>
            <p className="text-sm leading-relaxed text-slate-200">{finding.description}</p>
          </div>
          <div className="rounded-md border border-slate-800 bg-slate-950/70 p-4">
            <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">
              Potential Impact
            </div>
            <p className="text-sm leading-relaxed text-slate-200">{finding.impact}</p>
          </div>
        </div>
      </div>

      {/* Supporting Evidence */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
        <div className="mb-3 flex items-center gap-2">
          <Code2 className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-slate-100">Supporting Evidence</h2>
        </div>
        <pre className="overflow-x-auto rounded-md border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-300">
          {JSON.stringify(finding.evidence, null, 2)}
        </pre>
      </div>

      {/* Advisory Remediation */}
      <RemediationPanel remediation={finding.remediation} />

      {/* References */}
      {finding.references.length > 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
          <div className="mb-3 flex items-center gap-2">
            <BookOpen className="h-4 w-4 text-slate-400" />
            <h2 className="text-sm font-semibold text-slate-100">Security References</h2>
          </div>
          <ul className="space-y-1.5 text-xs text-slate-300">
            {finding.references.map((ref) => (
              <li key={`${ref.framework}-${ref.identifier}`}>
                <span className="font-mono font-semibold text-sky-300">
                  {ref.framework} {ref.identifier}
                </span>
                : {ref.title}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
