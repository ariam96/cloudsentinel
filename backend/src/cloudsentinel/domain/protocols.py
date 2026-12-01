"""Inter-module Protocol contracts preventing tight coupling across engines."""

from typing import Any, Literal, Protocol

from cloudsentinel.domain.enums import ResourceType
from cloudsentinel.domain.findings import FindingDraft, RemediationAdvice, RuleMatch, RuleMetadata
from cloudsentinel.domain.graph import AttackPathResult, GraphAnalysisResult
from cloudsentinel.domain.resources import DiscoveredResource, DiscoverySnapshot, ResourceEdge
from cloudsentinel.domain.scoring import PostureScore, ScoreBreakdown


class ResourceProvider(Protocol):
    """Contract for Demo and AWS read-only resource discovery providers."""

    mode: Literal["demo", "aws"]

    def discover(self, regions: list[str]) -> DiscoverySnapshot:
        """Discover resources and relationships across the requested regions."""
        ...


class AnalysisContextView(Protocol):
    """Read-only indexed view over a DiscoverySnapshot used by security rules."""

    @property
    def snapshot(self) -> DiscoverySnapshot: ...

    def get_resource(self, resource_uid: str) -> DiscoveredResource | None: ...

    def by_type(self, resource_type: ResourceType) -> list[DiscoveredResource]: ...

    def outgoing_edges(self, resource_uid: str) -> list[ResourceEdge]: ...

    def incoming_edges(self, resource_uid: str) -> list[ResourceEdge]: ...

    def subnet_route_table(self, subnet_uid: str) -> DiscoveredResource | None: ...

    def attached_igws_for_vpc(self, vpc_id: str) -> set[str]: ...

    def security_groups_for_resource(
        self, resource: DiscoveredResource
    ) -> list[DiscoveredResource]: ...

    def attached_policies_for_principal(
        self, principal: DiscoveredResource
    ) -> list[tuple[str, dict[str, Any]]]: ...


class SecurityRule(Protocol):
    """Contract for a deterministic security detection rule."""

    metadata: RuleMetadata

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        """Evaluate the rule against the indexed environment snapshot."""
        ...


class GraphEngine(Protocol):
    """Contract for the NetworkX attack-path graph analysis engine."""

    def analyze(
        self,
        snapshot: DiscoverySnapshot,
        findings: list[FindingDraft],
    ) -> GraphAnalysisResult:
        """Build structural/exploitable graph and identify ranked attack paths."""
        ...


class RiskScoringEngine(Protocol):
    """Contract for deterministic, explainable risk and posture scoring."""

    formula_version: str

    def score_resources(
        self,
        snapshot: DiscoverySnapshot,
        findings: list[FindingDraft],
        graph_result: GraphAnalysisResult,
    ) -> dict[str, ScoreBreakdown]:
        """Compute individual risk scores with breakdown per resource UID."""
        ...

    def score_attack_path(
        self,
        path: AttackPathResult,
        resource_scores: dict[str, ScoreBreakdown],
    ) -> ScoreBreakdown:
        """Compute transparent risk score for an attack path."""
        ...

    def score_posture(
        self,
        resource_scores: dict[str, ScoreBreakdown],
        attack_paths: list[AttackPathResult],
        findings: list[FindingDraft],
    ) -> PostureScore:
        """Compute overall environment security posture score."""
        ...


class RemediationEngine(Protocol):
    """Contract for advisory-only remediation guidance generation."""

    def build_advice(
        self,
        finding: FindingDraft,
        resource: DiscoveredResource,
    ) -> RemediationAdvice:
        """Return safely parameterized advisory remediation for a finding."""
        ...
