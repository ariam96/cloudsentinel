import { Handle, Position, type NodeProps } from "@xyflow/react";
import {
  Cloud,
  Database,
  Globe,
  HardDrive,
  KeyRound,
  Network,
  Server,
  Shield,
  User,
  Zap,
} from "lucide-react";
import type { ResourceType } from "../types/api";
import type { ResourceFlowNode } from "../utils/graphLayout";
import { formatResourceType } from "./Badges";

function NodeIcon({ type }: { type: ResourceType }) {
  const cls = "h-4 w-4 shrink-0";
  switch (type) {
    case "internet":
    case "external_account":
      return <Globe className={`${cls} text-red-400`} />;
    case "ec2_instance":
      return <Server className={`${cls} text-sky-400`} />;
    case "rds_instance":
      return <Database className={`${cls} text-purple-400`} />;
    case "s3_bucket":
      return <HardDrive className={`${cls} text-emerald-400`} />;
    case "iam_role":
    case "iam_policy":
      return <KeyRound className={`${cls} text-amber-400`} />;
    case "iam_user":
      return <User className={`${cls} text-amber-300`} />;
    case "lambda_function":
      return <Zap className={`${cls} text-orange-400`} />;
    case "security_group":
      return <Shield className={`${cls} text-cyan-400`} />;
    case "vpc":
    case "subnet":
    case "route_table":
    case "internet_gateway":
      return <Network className={`${cls} text-slate-400`} />;
    default:
      return <Cloud className={`${cls} text-slate-400`} />;
  }
}

export function ResourceGraphNode({ data, selected }: NodeProps<ResourceFlowNode>) {
  const { graphNode, highlighted } = data;
  const borderCls = selected
    ? "border-sky-400 ring-2 ring-sky-400/30"
    : graphNode.is_virtual
      ? "border-red-500/70 bg-red-950/50"
      : highlighted
        ? "border-red-400/80 bg-slate-900"
        : graphNode.in_attack_path
          ? "border-amber-500/50 bg-slate-900"
          : "border-slate-700 bg-slate-900/90";

  return (
    <div className={`w-[240px] rounded-lg border px-3 py-2.5 shadow-sm ${borderCls}`}>
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !bg-slate-500" />
      <div className="mb-1 flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <NodeIcon type={graphNode.resource_type} />
          <span className="truncate text-[11px] font-medium uppercase tracking-wider text-slate-400">
            {formatResourceType(graphNode.resource_type)}
          </span>
        </div>
        {!graphNode.is_virtual && graphNode.risk_score > 0 && (
          <span
            className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
              graphNode.risk_score >= 70
                ? "bg-red-500/20 text-red-300"
                : graphNode.risk_score >= 40
                  ? "bg-amber-500/20 text-amber-300"
                  : "bg-slate-700 text-slate-200"
            }`}
          >
            {Math.round(graphNode.risk_score)}
          </span>
        )}
      </div>

      <div className="truncate text-xs font-semibold text-slate-100" title={graphNode.label}>
        {graphNode.label}
      </div>

      <div className="mt-1.5 flex items-center justify-between text-[10px] text-slate-400">
        <span className="truncate">{graphNode.region}</span>
        <div className="flex items-center gap-1.5">
          {graphNode.is_public && !graphNode.is_virtual && (
            <span className="rounded bg-red-500/15 px-1.5 py-0.5 font-medium text-red-300">
              PUBLIC
            </span>
          )}
          {graphNode.finding_count > 0 && (
            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
              {graphNode.finding_count} finding{graphNode.finding_count === 1 ? "" : "s"}
            </span>
          )}
        </div>
      </div>
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !bg-slate-500" />
    </div>
  );
}
