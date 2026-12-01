import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from cloudsentinel.api.schemas.graph import AttackPathSummaryResponse
from cloudsentinel.api.schemas.scans import ScanResponse
from cloudsentinel.domain import Confidence, ResourceType, Sensitivity, Severity


class VulnerableResourceSummary(BaseModel):
    id: uuid.UUID
    resource_uid: str
    name: str
    resource_type: ResourceType
    region: str
    is_public: bool
    sensitivity: Sensitivity
    risk_score: float
    finding_count: int


class DashboardSummaryResponse(BaseModel):
    scan: ScanResponse | None
    environment_name: str | None
    posture_score: float | None
    posture_grade: str | None
    posture_breakdown: dict[str, Any]
    total_resources: int
    public_resource_count: int
    resources_by_type: dict[str, int]
    findings_by_severity: dict[str, int]
    confirmed_finding_count: int
    potential_finding_count: int
    top_vulnerable_resources: list[VulnerableResourceSummary]
    critical_attack_paths: list[AttackPathSummaryResponse]
    recent_scans: list[ScanResponse]


class TrendPointResponse(BaseModel):
    scan_id: uuid.UUID
    environment_id: uuid.UUID
    started_at: datetime
    posture_score: float | None
    total_resources: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    attack_path_count: int


class PostureTrendsResponse(BaseModel):
    environment_id: uuid.UUID | None
    points: list[TrendPointResponse]


class FindingDeltaItem(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    resource_uid: str
    resource_name: str


class AttackPathDeltaItem(BaseModel):
    path_hash: str
    title: str
    severity: Severity
    risk_score: float
    hop_count: int


class ScanComparisonResponse(BaseModel):
    baseline_scan: ScanResponse
    target_scan: ScanResponse
    posture_score_delta: float | None
    attack_path_delta: int
    severity_deltas: dict[str, int]
    new_findings: list[FindingDeltaItem]
    resolved_findings: list[FindingDeltaItem]
    new_attack_paths: list[AttackPathDeltaItem]
    eliminated_attack_paths: list[AttackPathDeltaItem]
