import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel

from cloudsentinel.domain import (
    ConditionStatus,
    Confidence,
    EdgeType,
    ResourceType,
    Sensitivity,
    Severity,
)


class AttackPathResourceRef(BaseModel):
    id: uuid.UUID
    resource_uid: str
    resource_type: ResourceType
    name: str
    region: str


class AttackPathSummaryResponse(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    path_hash: str
    title: str
    severity: Severity
    confidence: Confidence
    risk_score: float
    hop_count: int
    entry_resource: AttackPathResourceRef
    target_resource: AttackPathResourceRef
    summary: str
    created_at: datetime


class AttackPathDetailResponse(AttackPathSummaryResponse):
    steps: list[dict[str, Any]]
    finding_ids: list[str]
    score_breakdown: dict[str, Any]


class AttackPathListResponse(BaseModel):
    items: list[AttackPathSummaryResponse]
    total: int


class GraphNodeResponse(BaseModel):
    id: str
    resource_id: uuid.UUID | None
    resource_uid: str
    label: str
    resource_type: ResourceType
    region: str
    is_public: bool
    sensitivity: Sensitivity
    risk_score: float
    finding_count: int
    in_attack_path: bool
    is_virtual: bool


class GraphEdgeResponse(BaseModel):
    id: str
    source: str
    target: str
    edge_type: EdgeType
    is_exploitable: bool
    condition_status: ConditionStatus
    label: str
    in_highlighted_path: bool
    metadata: dict[str, Any]


class ScanGraphResponse(BaseModel):
    scan_id: uuid.UUID
    mode: Literal["attack_paths", "full_topology"]
    highlighted_path_id: uuid.UUID | None
    attack_path_count: int
    nodes: list[GraphNodeResponse]
    edges: list[GraphEdgeResponse]
