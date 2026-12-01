"""Normalized AWS resource and discovery snapshot domain models."""

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cloudsentinel.domain.enums import (
    ConditionStatus,
    EdgeType,
    EnvironmentMode,
    ResourceType,
    Sensitivity,
)


class DiscoveredResource(BaseModel):
    """Immutable normalized representation of a discovered cloud resource."""

    model_config = ConfigDict(frozen=True)

    resource_uid: str = Field(
        ...,
        min_length=1,
        max_length=512,
        description="Unique ARN or canonical AWS resource identifier.",
    )
    resource_type: ResourceType
    name: str = Field(..., min_length=1, max_length=255)
    region: str = Field(..., min_length=1, max_length=32)
    account_id: str = Field(..., min_length=1, max_length=32)
    is_public: bool = False
    sensitivity: Sensitivity = Sensitivity.LOW
    attributes: dict[str, Any] = Field(default_factory=dict)
    tags: dict[str, str] = Field(default_factory=dict)
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ResourceEdge(BaseModel):
    """Directed relationship between two discovered resources."""

    model_config = ConfigDict(frozen=True)

    source_uid: str = Field(..., min_length=1, max_length=512)
    target_uid: str = Field(..., min_length=1, max_length=512)
    edge_type: EdgeType
    is_exploitable: bool = False
    condition_status: ConditionStatus = ConditionStatus.STRUCTURAL
    metadata: dict[str, Any] = Field(default_factory=dict)


class DiscoveryWarning(BaseModel):
    """Non-fatal issue encountered during discovery (e.g., AccessDenied on one service)."""

    model_config = ConfigDict(frozen=True)

    service: str = Field(..., min_length=1, max_length=64)
    region: str = Field(..., min_length=1, max_length=32)
    code: str = Field(..., min_length=1, max_length=128)
    message: str = Field(..., min_length=1, max_length=1024)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DiscoverySnapshot(BaseModel):
    """Immutable point-in-time snapshot produced by a ResourceProvider."""

    model_config = ConfigDict(frozen=True)

    environment_name: str = Field(..., min_length=1, max_length=255)
    mode: EnvironmentMode
    account_id: str = Field(..., min_length=1, max_length=32)
    regions: list[str] = Field(default_factory=list)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    resources: list[DiscoveredResource] = Field(default_factory=list)
    relationships: list[ResourceEdge] = Field(default_factory=list)
    warnings: list[DiscoveryWarning] = Field(default_factory=list)
