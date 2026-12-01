import { useState } from "react";
import { AlertTriangle, Check, Copy, ShieldCheck, Terminal } from "lucide-react";
import type { RemediationAdvice } from "../types/api";

export function RemediationPanel({
  remediation,
}: {
  remediation: RemediationAdvice | Record<string, never>;
}) {
  const [tab, setTab] = useState<"cli" | "terraform">("cli");
  const [copied, setCopied] = useState(false);

  if (!("recommended_action" in remediation)) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-sm text-slate-400">
        No remediation template attached to this finding.
      </div>
    );
  }

  const activeSnippet =
    tab === "cli" ? remediation.aws_cli_command : remediation.terraform_snippet;

  const handleCopy = async () => {
    if (!activeSnippet) return;
    await navigator.clipboard.writeText(activeSnippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-sky-400" />
          <h3 className="text-base font-semibold text-slate-100">Remediation Guidance</h3>
        </div>
        {remediation.advisory_only && (
          <span className="inline-flex items-center gap-1.5 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
            Advisory Only - Never Auto-Applied
          </span>
        )}
      </div>

      <p className="mb-4 text-sm leading-relaxed text-slate-200">
        {remediation.recommended_action}
      </p>

      {(remediation.aws_cli_command || remediation.terraform_snippet) && (
        <div className="mb-4 overflow-hidden rounded-md border border-slate-800 bg-slate-950">
          <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/90 px-3 py-2">
            <div className="flex gap-1">
              <button
                type="button"
                onClick={() => setTab("cli")}
                className={`rounded px-2.5 py-1 text-xs font-medium ${
                  tab === "cli"
                    ? "bg-sky-500/20 text-sky-300"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                AWS CLI
              </button>
              <button
                type="button"
                onClick={() => setTab("terraform")}
                className={`rounded px-2.5 py-1 text-xs font-medium ${
                  tab === "terraform"
                    ? "bg-sky-500/20 text-sky-300"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Terraform HCL
              </button>
            </div>
            {activeSnippet && (
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? "Copied" : "Copy"}
              </button>
            )}
          </div>
          <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-slate-200">
            {activeSnippet || "No snippet available for this tab."}
          </pre>
        </div>
      )}

      <div className="grid gap-3 md:grid-cols-2">
        <div className="rounded-md border border-emerald-500/25 bg-emerald-500/5 p-3">
          <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            Expected Security Improvement
          </div>
          <p className="text-xs leading-relaxed text-slate-300">
            {remediation.expected_security_improvement}
          </p>
        </div>
        <div className="rounded-md border border-amber-500/25 bg-amber-500/5 p-3">
          <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5" />
            Operational Impact
          </div>
          <p className="text-xs leading-relaxed text-slate-300">
            {remediation.operational_impact}
          </p>
        </div>
      </div>
    </div>
  );
}
