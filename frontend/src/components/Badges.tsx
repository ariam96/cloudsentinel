import type { Confidence, FindingStatus, ResourceType, Severity } from "../types/api";

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "bg-red-500/15 text-red-300 border-red-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  informational: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  const cls =
    confidence === "confirmed"
      ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
      : "bg-indigo-500/10 text-indigo-300 border-indigo-500/30";
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium capitalize ${cls}`}
    >
      {confidence}
    </span>
  );
}

const STATUS_STYLES: Record<FindingStatus, string> = {
  open: "bg-rose-500/10 text-rose-300 border-rose-500/30",
  acknowledged: "bg-amber-500/10 text-amber-300 border-amber-500/30",
  resolved: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  false_positive: "bg-slate-600/20 text-slate-300 border-slate-500/30",
};

export function StatusBadge({ status }: { status: FindingStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium capitalize ${STATUS_STYLES[status]}`}
    >
      {status.replace("_", " ")}
    </span>
  );
}

export function GradeBadge({ grade }: { grade: string | null }) {
  if (!grade) return null;
  const colorMap: Record<string, string> = {
    A: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
    B: "bg-teal-500/15 text-teal-300 border-teal-500/40",
    C: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    D: "bg-orange-500/15 text-orange-300 border-orange-500/40",
    F: "bg-red-500/15 text-red-300 border-red-500/40",
  };
  return (
    <span
      className={`inline-flex h-8 w-8 items-center justify-center rounded-md border text-sm font-bold ${colorMap[grade] || colorMap.F}`}
    >
      {grade}
    </span>
  );
}

const RESOURCE_LABELS: Record<ResourceType, string> = {
  ec2_instance: "EC2 Instance",
  ebs_volume: "EBS Volume",
  security_group: "Security Group",
  vpc: "VPC",
  subnet: "Subnet",
  internet_gateway: "Internet Gateway",
  route_table: "Route Table",
  iam_user: "IAM User",
  iam_role: "IAM Role",
  iam_policy: "IAM Policy",
  s3_bucket: "S3 Bucket",
  rds_instance: "RDS Database",
  lambda_function: "Lambda Function",
  internet: "Internet",
  external_account: "External Account",
};

export function formatResourceType(type: ResourceType): string {
  return RESOURCE_LABELS[type] ?? type;
}
