import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from cloudsentinel.domain import (
    ComplianceReference,
    Confidence,
    FindingCategory,
    FindingStatus,
    ResourceType,
    Severity,
)


class FindingResourceRef(BaseModel):
    id: uuid.UUID
    resource_uid: str
    resource_type: ResourceType
    name: str
    region: str


class FindingSummaryResponse(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    rule_id: str
    rule_name: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    title: str
    resource: FindingResourceRef
    created_at: datetime


class FindingDetailResponse(FindingSummaryResponse):
    description: str
    impact: str
    evidence: dict[str, Any]
    remediation: dict[str, Any]
    references: list[dict[str, Any]]


class FindingListResponse(BaseModel):
    items: list[FindingSummaryResponse]
    total: int
    limit: int
    offset: int


class FindingStatusUpdateRequest(BaseModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=500)


class RuleCatalogItemResponse(BaseModel):
    rule_id: str
    name: str
    description: str
    severity: Severity
    category: FindingCategory
    resource_types: list[ResourceType]
    references: list[ComplianceReference]
