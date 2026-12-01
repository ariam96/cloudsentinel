import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from cloudsentinel.domain import ConditionStatus, EdgeType, ResourceType, Sensitivity


class ResourceSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    resource_uid: str
    resource_type: ResourceType
    name: str
    region: str
    account_id: str
    is_public: bool
    sensitivity: Sensitivity
    risk_score: float
    tags: dict[str, str]
    discovered_at: datetime


class ResourceEdgeResponse(BaseModel):
    id: uuid.UUID
    direction: str
    relationship_type: EdgeType
    is_exploitable: bool
    condition_status: ConditionStatus
    neighbor_id: uuid.UUID
    neighbor_uid: str
    neighbor_name: str
    neighbor_type: ResourceType
    metadata: dict[str, Any]


class ResourceDetailResponse(ResourceSummaryResponse):
    score_breakdown: dict[str, Any]
    attributes: dict[str, Any]
    relationships: list[ResourceEdgeResponse]


class ResourceListResponse(BaseModel):
    items: list[ResourceSummaryResponse]
    total: int
    limit: int
    offset: int
