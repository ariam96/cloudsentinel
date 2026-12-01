"""Security rule, finding, and advisory remediation domain models."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cloudsentinel.domain.enums import (
    Confidence,
    FindingCategory,
    ResourceType,
    Severity,
)


class ComplianceReference(BaseModel):
    """External security framework reference (CIS, CWE, MITRE ATT&CK, AWS docs)."""

    model_config = ConfigDict(frozen=True)

    framework: str = Field(..., min_length=1, max_length=64)
    identifier: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=255)
    url: str | None = None


class RuleMetadata(BaseModel):
    """Declarative metadata describing a deterministic security detection rule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(..., pattern=r"^CS-[A-Z0-9]+-\d{3}$")
    name: str = Field(..., min_length=1, max_length=255)
    description: str = Field(..., min_length=1)
    severity: Severity
    category: FindingCategory
    resource_types: tuple[ResourceType, ...]
    references: tuple[ComplianceReference, ...] = ()


class RuleMatch(BaseModel):
    """Concrete detection hit produced by a SecurityRule."""

    model_config = ConfigDict(frozen=True)

    resource_uid: str = Field(..., min_length=1, max_length=512)
    title: str = Field(..., min_length=1, max_length=512)
    reason: str = Field(..., min_length=1)
    impact: str = Field(..., min_length=1)
    confidence: Confidence
    severity_override: Severity | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class RemediationAdvice(BaseModel):
    """Advisory-only corrective guidance for a detected security finding."""

    model_config = ConfigDict(frozen=True)

    problem_summary: str = Field(..., min_length=1)
    recommended_action: str = Field(..., min_length=1)
    aws_cli_command: str | None = None
    terraform_snippet: str | None = None
    expected_security_improvement: str = Field(..., min_length=1)
    operational_impact: str = Field(..., min_length=1)
    advisory_only: bool = True


class FindingDraft(BaseModel):
    """Fully enriched pre-persistence finding combining rule metadata, match, and remediation."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(..., pattern=r"^CS-[A-Z0-9]+-\d{3}$")
    rule_name: str = Field(..., min_length=1, max_length=255)
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    resource_uid: str = Field(..., min_length=1, max_length=512)
    title: str = Field(..., min_length=1, max_length=512)
    description: str = Field(..., min_length=1)
    impact: str = Field(..., min_length=1)
    evidence: dict[str, Any] = Field(default_factory=dict)
    references: list[ComplianceReference] = Field(default_factory=list)
    remediation: RemediationAdvice | None = None
