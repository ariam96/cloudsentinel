"""Shared domain contracts for CloudSentinel.

All internal modules (discovery, detection, graph, scoring, remediation, db, api)
depend exclusively on these immutable contracts to enforce clean boundaries.
"""

from cloudsentinel.domain.enums import (
    ConditionStatus,
    Confidence,
    EdgeType,
    EnvironmentMode,
    FindingCategory,
    FindingStatus,
    ResourceType,
    ScanStatus,
    Sensitivity,
    Severity,
    UserRole,
)
from cloudsentinel.domain.findings import (
    ComplianceReference,
    FindingDraft,
    RemediationAdvice,
    RuleMatch,
    RuleMetadata,
)
from cloudsentinel.domain.graph import (
    AttackPathResult,
    AttackPathStep,
    GraphAnalysisResult,
    TransitionCondition,
)
from cloudsentinel.domain.protocols import (
    AnalysisContextView,
    GraphEngine,
    RemediationEngine,
    ResourceProvider,
    RiskScoringEngine,
    SecurityRule,
)
from cloudsentinel.domain.resources import (
    DiscoveredResource,
    DiscoverySnapshot,
    DiscoveryWarning,
    ResourceEdge,
)
from cloudsentinel.domain.scoring import (
    PostureScore,
    ScoreBreakdown,
    ScoreComponent,
)

__all__ = [
    "AnalysisContextView",
    "AttackPathResult",
    "AttackPathStep",
    "ComplianceReference",
    "ConditionStatus",
    "Confidence",
    "DiscoveredResource",
    "DiscoverySnapshot",
    "DiscoveryWarning",
    "EdgeType",
    "EnvironmentMode",
    "FindingCategory",
    "FindingDraft",
    "FindingStatus",
    "GraphAnalysisResult",
    "GraphEngine",
    "PostureScore",
    "RemediationAdvice",
    "RemediationEngine",
    "ResourceEdge",
    "ResourceProvider",
    "ResourceType",
    "RiskScoringEngine",
    "RuleMatch",
    "RuleMetadata",
    "ScanStatus",
    "ScoreBreakdown",
    "ScoreComponent",
    "SecurityRule",
    "Sensitivity",
    "Severity",
    "TransitionCondition",
    "UserRole",
]
