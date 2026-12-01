export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Confidence = "confirmed" | "potential";
export type FindingCategory = "iam" | "network" | "storage" | "compute" | "database" | "serverless";
export type FindingStatus = "open" | "acknowledged" | "resolved" | "false_positive";
export type UserRole = "admin" | "analyst" | "viewer";
export type EnvironmentMode = "demo" | "aws";
export type ScanStatus = "pending" | "running" | "completed" | "completed_with_warnings" | "failed";
export type Sensitivity = "critical" | "high" | "medium" | "low";
export type ConditionStatus = "structural" | "confirmed" | "conditional";

export type ResourceType =
  | "ec2_instance"
  | "ebs_volume"
  | "security_group"
  | "vpc"
  | "subnet"
  | "internet_gateway"
  | "route_table"
  | "iam_user"
  | "iam_role"
  | "iam_policy"
  | "s3_bucket"
  | "rds_instance"
  | "lambda_function"
  | "internet"
  | "external_account";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface Environment {
  id: string;
  name: string;
  mode: EnvironmentMode;
  aws_account_id: string | null;
  aws_role_arn: string | null;
  regions: string[];
  demo_scenario: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanWarning {
  service: string;
  region: string;
  code: string;
  message: string;
  timestamp: string;
}

export interface Scan {
  id: string;
  environment_id: string;
  status: ScanStatus;
  triggered_by: string | null;
  started_at: string;
  completed_at: string | null;
  posture_score: number | null;
  total_resources: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  attack_path_count: number;
  warnings: ScanWarning[];
  summary_metrics: Record<string, unknown>;
  error_message: string | null;
}

export interface ScanListResponse {
  items: Scan[];
  total: number;
  limit: number;
  offset: number;
}

export interface ScoreComponent {
  factor: string;
  value: number;
  detail: string;
}

export interface ScoreBreakdown {
  final_score: number;
  formula_version: string;
  components: ScoreComponent[];
}

export interface ResourceRef {
  id: string;
  resource_uid: string;
  resource_type: ResourceType;
  name: string;
  region: string;
}

export interface AttackPathStep {
  order: number;
  source_uid: string;
  target_uid: string;
  edge_type: string;
  condition: {
    status: ConditionStatus;
    mechanism: string;
    explicit_deny_checked: boolean;
    caveats: string[];
    evidence: Record<string, unknown>;
  };
  explanation: string;
}

export interface AttackPathSummary {
  id: string;
  scan_id: string;
  path_hash: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  risk_score: number;
  hop_count: number;
  entry_resource: ResourceRef;
  target_resource: ResourceRef;
  summary: string;
  created_at: string;
}

export interface AttackPathDetail extends AttackPathSummary {
  steps: AttackPathStep[];
  finding_ids: string[];
  score_breakdown: ScoreBreakdown | Record<string, never>;
}

export interface AttackPathListResponse {
  items: AttackPathSummary[];
  total: number;
}

export interface VulnerableResourceSummary {
  id: string;
  resource_uid: string;
  name: string;
  resource_type: ResourceType;
  region: string;
  is_public: boolean;
  sensitivity: Sensitivity;
  risk_score: number;
  finding_count: number;
}

export interface DashboardSummary {
  scan: Scan | null;
  environment_name: string | null;
  posture_score: number | null;
  posture_grade: string | null;
  posture_breakdown: ScoreBreakdown | Record<string, never>;
  total_resources: number;
  public_resource_count: number;
  resources_by_type: Record<string, number>;
  findings_by_severity: Record<Severity, number>;
  confirmed_finding_count: number;
  potential_finding_count: number;
  top_vulnerable_resources: VulnerableResourceSummary[];
  critical_attack_paths: AttackPathSummary[];
  recent_scans: Scan[];
}

export interface TrendPoint {
  scan_id: string;
  environment_id: string;
  started_at: string;
  posture_score: number | null;
  total_resources: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  attack_path_count: number;
}

export interface PostureTrendsResponse {
  environment_id: string | null;
  points: TrendPoint[];
}

export interface RemediationAdvice {
  problem_summary: string;
  recommended_action: string;
  aws_cli_command: string | null;
  terraform_snippet: string | null;
  expected_security_improvement: string;
  operational_impact: string;
  advisory_only: boolean;
}

export interface ComplianceReference {
  framework: string;
  identifier: string;
  title: string;
  url: string | null;
}

export interface FindingSummary {
  id: string;
  scan_id: string;
  rule_id: string;
  rule_name: string;
  category: FindingCategory;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  title: string;
  resource: ResourceRef;
  created_at: string;
}

export interface FindingDetail extends FindingSummary {
  description: string;
  impact: string;
  evidence: Record<string, unknown>;
  remediation: RemediationAdvice | Record<string, never>;
  references: ComplianceReference[];
}

export interface FindingListResponse {
  items: FindingSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface ResourceSummary {
  id: string;
  scan_id: string;
  resource_uid: string;
  resource_type: ResourceType;
  name: string;
  region: string;
  account_id: string;
  is_public: boolean;
  sensitivity: Sensitivity;
  risk_score: number;
  tags: Record<string, string>;
  discovered_at: string;
}

export interface ResourceEdge {
  id: string;
  direction: "incoming" | "outgoing";
  relationship_type: string;
  is_exploitable: boolean;
  condition_status: ConditionStatus;
  neighbor_id: string;
  neighbor_uid: string;
  neighbor_name: string;
  neighbor_type: ResourceType;
  metadata: Record<string, unknown>;
}

export interface ResourceDetail extends ResourceSummary {
  score_breakdown: ScoreBreakdown | Record<string, never>;
  attributes: Record<string, unknown>;
  relationships: ResourceEdge[];
}

export interface ResourceListResponse {
  items: ResourceSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface GraphNodeData {
  id: string;
  resource_id: string | null;
  resource_uid: string;
  label: string;
  resource_type: ResourceType;
  region: string;
  is_public: boolean;
  sensitivity: Sensitivity;
  risk_score: number;
  finding_count: number;
  in_attack_path: boolean;
  is_virtual: boolean;
}

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  edge_type: string;
  is_exploitable: boolean;
  condition_status: ConditionStatus;
  label: string;
  in_highlighted_path: boolean;
  metadata: Record<string, unknown>;
}

export interface ScanGraphResponse {
  scan_id: string;
  mode: "attack_paths" | "full_topology";
  highlighted_path_id: string | null;
  attack_path_count: number;
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
}

export interface ScanComparison {
  baseline_scan: Scan;
  target_scan: Scan;
  posture_score_delta: number | null;
  attack_path_delta: number;
  severity_deltas: Record<Severity, number>;
  new_findings: Array<{
    rule_id: string;
    title: string;
    severity: Severity;
    confidence: Confidence;
    resource_uid: string;
    resource_name: string;
  }>;
  resolved_findings: Array<{
    rule_id: string;
    title: string;
    severity: Severity;
    confidence: Confidence;
    resource_uid: string;
    resource_name: string;
  }>;
  new_attack_paths: Array<{
    path_hash: string;
    title: string;
    severity: Severity;
    risk_score: number;
    hop_count: number;
  }>;
  eliminated_attack_paths: Array<{
    path_hash: string;
    title: string;
    severity: Severity;
    risk_score: number;
    hop_count: number;
  }>;
}
