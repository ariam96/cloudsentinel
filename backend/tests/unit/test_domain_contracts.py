"""Unit tests for shared immutable domain contracts."""

import pytest
from pydantic import ValidationError

from cloudsentinel.domain import (
    ConditionStatus,
    Confidence,
    DiscoveredResource,
    EdgeType,
    FindingCategory,
    ResourceType,
    RuleMetadata,
    ScoreBreakdown,
    Severity,
)


@pytest.mark.unit
def test_severity_ranking_is_strictly_ordered() -> None:
    ordered = [
        Severity.INFORMATIONAL,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ]
    ranks = [sev.rank for sev in ordered]
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == len(ordered)


@pytest.mark.unit
def test_core_aws_resource_types_complete() -> None:
    expected = {
        ResourceType.EC2_INSTANCE,
        ResourceType.EBS_VOLUME,
        ResourceType.SECURITY_GROUP,
        ResourceType.VPC,
        ResourceType.SUBNET,
        ResourceType.INTERNET_GATEWAY,
        ResourceType.ROUTE_TABLE,
        ResourceType.IAM_USER,
        ResourceType.IAM_ROLE,
        ResourceType.IAM_POLICY,
        ResourceType.S3_BUCKET,
        ResourceType.RDS_INSTANCE,
        ResourceType.LAMBDA_FUNCTION,
    }
    assert ResourceType.core_aws_types() == expected


@pytest.mark.unit
def test_edge_types_separate_structural_from_exploitable() -> None:
    assert not EdgeType.IN_VPC.is_exploitable_type
    assert not EdgeType.IN_SUBNET.is_exploitable_type
    assert not EdgeType.ATTACHED_TO.is_exploitable_type
    assert EdgeType.EXPOSES_TO_INTERNET.is_exploitable_type
    assert EdgeType.CAN_ASSUME_ROLE.is_exploitable_type
    assert EdgeType.CAN_ESCALATE_TO.is_exploitable_type


@pytest.mark.unit
def test_discovered_resource_is_immutable() -> None:
    res = DiscoveredResource(
        resource_uid="i-1234567890abcdef0",
        resource_type=ResourceType.EC2_INSTANCE,
        name="web-01",
        region="us-east-1",
        account_id="111122223333",
    )
    with pytest.raises(ValidationError):
        res.name = "mutated"  # type: ignore[misc]


@pytest.mark.unit
def test_rule_metadata_enforces_rule_id_pattern() -> None:
    valid = RuleMetadata(
        rule_id="CS-IAM-001",
        name="Wildcard Admin Policy",
        description="Detects Action:* on Resource:*.",
        severity=Severity.CRITICAL,
        category=FindingCategory.IAM,
        resource_types=(ResourceType.IAM_POLICY,),
    )
    assert valid.rule_id == "CS-IAM-001"

    with pytest.raises(ValidationError):
        RuleMetadata(
            rule_id="invalid-id",
            name="Bad Rule",
            description="Should fail regex.",
            severity=Severity.LOW,
            category=FindingCategory.IAM,
            resource_types=(ResourceType.IAM_POLICY,),
        )


@pytest.mark.unit
def test_score_breakdown_bounds_enforced() -> None:
    valid = ScoreBreakdown(final_score=87.5)
    assert valid.final_score == 87.5
    assert ConditionStatus.CONFIRMED == "confirmed"
    assert Confidence.CONFIRMED == "confirmed"

    with pytest.raises(ValidationError):
        ScoreBreakdown(final_score=101.0)

    with pytest.raises(ValidationError):
        ScoreBreakdown(final_score=-1.0)
