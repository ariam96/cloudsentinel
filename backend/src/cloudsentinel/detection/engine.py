from cloudsentinel.detection.context import AnalysisContext
from cloudsentinel.detection.rules.iam_rules import (
    BroadServiceWildcardPolicyRule,
    ConsoleUserWithoutMfaRule,
    PrivilegeEscalationPolicyRule,
    RiskyRoleTrustPolicyRule,
    StaleAccessKeyRule,
    WildcardAdminPolicyRule,
)
from cloudsentinel.detection.rules.network_rules import (
    ExposedDatabasePortsRule,
    ExposedManagementPortsRule,
    PublicEc2InstanceRule,
    UnrestrictedAppIngressRule,
    VpcFlowLogsDisabledRule,
)
from cloudsentinel.detection.rules.storage_rules import (
    PublicS3BucketRule,
    S3EncryptionDisabledRule,
    S3VersioningDisabledRule,
)
from cloudsentinel.detection.rules.workload_rules import (
    Ec2ImdsV2NotEnforcedRule,
    LambdaPublicFunctionUrlRule,
    PublicRdsInstanceRule,
    RdsDeletionProtectionDisabledRule,
    RdsEncryptionDisabledRule,
    UnencryptedEbsVolumeRule,
)
from cloudsentinel.domain import DiscoverySnapshot, FindingDraft, RuleMetadata, SecurityRule


class RuleRegistry:
    """Stores unique deterministic SecurityRule instances keyed by rule_id."""

    def __init__(self) -> None:
        self._rules: dict[str, SecurityRule] = {}

    def register(self, rule: SecurityRule) -> None:
        rid = rule.metadata.rule_id
        if rid in self._rules:
            raise ValueError(f"Duplicate security rule ID: '{rid}'")
        self._rules[rid] = rule

    def list_rules(self) -> list[SecurityRule]:
        return [self._rules[rid] for rid in sorted(self._rules)]

    def list_metadata(self) -> list[RuleMetadata]:
        return [rule.metadata for rule in self.list_rules()]


def build_default_registry() -> RuleRegistry:
    registry = RuleRegistry()
    builtin_rules: tuple[SecurityRule, ...] = (
        WildcardAdminPolicyRule(),
        BroadServiceWildcardPolicyRule(),
        PrivilegeEscalationPolicyRule(),
        RiskyRoleTrustPolicyRule(),
        StaleAccessKeyRule(),
        ConsoleUserWithoutMfaRule(),
        PublicEc2InstanceRule(),
        ExposedManagementPortsRule(),
        ExposedDatabasePortsRule(),
        UnrestrictedAppIngressRule(),
        VpcFlowLogsDisabledRule(),
        PublicS3BucketRule(),
        S3EncryptionDisabledRule(),
        S3VersioningDisabledRule(),
        PublicRdsInstanceRule(),
        RdsEncryptionDisabledRule(),
        RdsDeletionProtectionDisabledRule(),
        UnencryptedEbsVolumeRule(),
        Ec2ImdsV2NotEnforcedRule(),
        LambdaPublicFunctionUrlRule(),
    )
    for rule in builtin_rules:
        registry.register(rule)
    return registry


class DetectionEngine:
    """Evaluates all registered rules deterministically against a DiscoverySnapshot."""

    def __init__(self, registry: RuleRegistry | None = None) -> None:
        self._registry = registry or build_default_registry()

    @property
    def registry(self) -> RuleRegistry:
        return self._registry

    def run(self, snapshot: DiscoverySnapshot) -> list[FindingDraft]:
        ctx = AnalysisContext(snapshot)
        drafts: list[FindingDraft] = []

        for rule in self._registry.list_rules():
            meta = rule.metadata
            for match in rule.evaluate(ctx):
                drafts.append(
                    FindingDraft(
                        rule_id=meta.rule_id,
                        rule_name=meta.name,
                        category=meta.category,
                        severity=match.severity_override or meta.severity,
                        confidence=match.confidence,
                        resource_uid=match.resource_uid,
                        title=match.title,
                        description=match.reason,
                        impact=match.impact,
                        evidence=dict(match.evidence),
                        references=list(meta.references),
                    )
                )

        drafts.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.resource_uid))
        return drafts
