"""Explainable deterministic risk scoring domain contracts."""

from pydantic import BaseModel, ConfigDict, Field


class ScoreComponent(BaseModel):
    """Single auditable factor contributing to a risk or posture score."""

    model_config = ConfigDict(frozen=True)

    factor: str = Field(..., min_length=1, max_length=64)
    value: float
    detail: str = Field(..., min_length=1, max_length=512)


class ScoreBreakdown(BaseModel):
    """Transparent mathematical breakdown explaining how a score was computed."""

    model_config = ConfigDict(frozen=True)

    final_score: float = Field(..., ge=0.0, le=100.0)
    formula_version: str = Field(default="1.0", min_length=1, max_length=32)
    components: list[ScoreComponent] = Field(default_factory=list)


class PostureScore(BaseModel):
    """Overall environment security posture (100 = healthiest, 0 = critical exposure)."""

    model_config = ConfigDict(frozen=True)

    score: float = Field(..., ge=0.0, le=100.0)
    grade: str = Field(..., pattern=r"^[A-F]$")
    breakdown: ScoreBreakdown
