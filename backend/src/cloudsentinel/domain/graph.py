"""Attack-path graph domain contracts with explicit transition preconditions."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cloudsentinel.domain.enums import ConditionStatus, Confidence, EdgeType, Severity
from cloudsentinel.domain.resources import ResourceEdge


class TransitionCondition(BaseModel):
    """Explicit authorization or network proof justifying an exploitable edge."""

    model_config = ConfigDict(frozen=True)

    status: ConditionStatus
    mechanism: str = Field(..., min_length=1, max_length=128)
    explicit_deny_checked: bool = False
    caveats: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)


class AttackPathStep(BaseModel):
    """Single directed exploitable hop within an attack path."""

    model_config = ConfigDict(frozen=True)

    order: int = Field(..., ge=1)
    source_uid: str = Field(..., min_length=1, max_length=512)
    target_uid: str = Field(..., min_length=1, max_length=512)
    edge_type: EdgeType
    condition: TransitionCondition
    explanation: str = Field(..., min_length=1)


class AttackPathResult(BaseModel):
    """Exploitable chain from an exposed entry point to a sensitive target."""

    model_config = ConfigDict(frozen=True)

    path_hash: str = Field(..., min_length=8, max_length=64)
    title: str = Field(..., min_length=1, max_length=512)
    severity: Severity
    confidence: Confidence
    entry_uid: str = Field(..., min_length=1, max_length=512)
    target_uid: str = Field(..., min_length=1, max_length=512)
    intermediate_uids: list[str] = Field(default_factory=list)
    steps: list[AttackPathStep] = Field(..., min_length=1)
    related_rule_ids: list[str] = Field(default_factory=list)
    summary: str = Field(..., min_length=1)

    @property
    def hop_count(self) -> int:
        """Number of exploitable transitions in this path."""
        return len(self.steps)


class GraphAnalysisResult(BaseModel):
    """Complete output of the Attack Path Graph Engine."""

    model_config = ConfigDict(frozen=True)

    edges: list[ResourceEdge] = Field(default_factory=list)
    attack_paths: list[AttackPathResult] = Field(default_factory=list)
    blast_radius_by_uid: dict[str, int] = Field(default_factory=dict)
    path_membership_by_uid: dict[str, ConditionStatus] = Field(default_factory=dict)
