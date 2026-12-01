import pytest

from cloudsentinel.domain import (
    ConditionStatus,
    Confidence,
    DiscoveredResource,
    DiscoverySnapshot,
    EdgeType,
    EnvironmentMode,
    ResourceEdge,
    ResourceType,
    Sensitivity,
)
from cloudsentinel.graph.engine import AttackPathGraphEngine


def _base_public_ec2_with_role(policy_doc: dict[str, object]) -> DiscoverySnapshot:
    resources = [
        DiscoveredResource(
            resource_uid="vpc-1",
            resource_type=ResourceType.VPC,
            name="vpc-1",
            region="us-east-1",
            account_id="111122223333",
            attributes={"cidr_block": "10.0.0.0/16"},
        ),
        DiscoveredResource(
            resource_uid="igw-1",
            resource_type=ResourceType.INTERNET_GATEWAY,
            name="igw-1",
            region="us-east-1",
            account_id="111122223333",
            attributes={"attached_vpc_ids": ["vpc-1"]},
        ),
        DiscoveredResource(
            resource_uid="subnet-1",
            resource_type=ResourceType.SUBNET,
            name="subnet-1",
            region="us-east-1",
            account_id="111122223333",
            attributes={"vpc_id": "vpc-1"},
        ),
        DiscoveredResource(
            resource_uid="rtb-1",
            resource_type=ResourceType.ROUTE_TABLE,
            name="rtb-1",
            region="us-east-1",
            account_id="111122223333",
            attributes={
                "vpc_id": "vpc-1",
                "is_main": True,
                "associated_subnet_ids": ["subnet-1"],
                "routes": [{"destination_cidr": "0.0.0.0/0", "target": "igw-1", "state": "active"}],
            },
        ),
        DiscoveredResource(
            resource_uid="sg-1",
            resource_type=ResourceType.SECURITY_GROUP,
            name="sg-1",
            region="us-east-1",
            account_id="111122223333",
            attributes={
                "vpc_id": "vpc-1",
                "ingress_rules": [
                    {
                        "protocol": "tcp",
                        "from_port": 22,
                        "to_port": 22,
                        "cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "source_sgs": [],
                    }
                ],
            },
        ),
        DiscoveredResource(
            resource_uid="i-pub",
            resource_type=ResourceType.EC2_INSTANCE,
            name="pub-host",
            region="us-east-1",
            account_id="111122223333",
            is_public=True,
            attributes={
                "vpc_id": "vpc-1",
                "subnet_id": "subnet-1",
                "public_ip": "54.10.10.10",
                "security_group_ids": ["sg-1"],
                "iam_instance_profile_role_arn": "arn:aws:iam::111122223333:role/app-role",
                "http_tokens": "optional",
            },
        ),
        DiscoveredResource(
            resource_uid="arn:aws:iam::111122223333:role/app-role",
            resource_type=ResourceType.IAM_ROLE,
            name="app-role",
            region="global",
            account_id="111122223333",
            attributes={
                "assume_role_policy": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
                "attached_policy_arns": ["arn:aws:iam::111122223333:policy/app-pol"],
            },
        ),
        DiscoveredResource(
            resource_uid="arn:aws:iam::111122223333:policy/app-pol",
            resource_type=ResourceType.IAM_POLICY,
            name="app-pol",
            region="global",
            account_id="111122223333",
            attributes={"document": policy_doc},
        ),
        DiscoveredResource(
            resource_uid="arn:aws:s3:::secret-bucket",
            resource_type=ResourceType.S3_BUCKET,
            name="secret-bucket",
            region="us-east-1",
            account_id="111122223333",
            sensitivity=Sensitivity.CRITICAL,
            attributes={
                "public_access_block": {
                    "block_public_acls": True,
                    "ignore_public_acls": True,
                    "block_public_policy": True,
                    "restrict_public_buckets": True,
                }
            },
        ),
    ]
    return DiscoverySnapshot(
        environment_name="graph-unit",
        mode=EnvironmentMode.DEMO,
        account_id="111122223333",
        regions=["us-east-1"],
        resources=resources,
        relationships=[
            ResourceEdge(
                source_uid="i-pub",
                target_uid="arn:aws:s3:::secret-bucket",
                edge_type=EdgeType.ATTACHED_TO,
                is_exploitable=False,
                condition_status=ConditionStatus.STRUCTURAL,
            )
        ],
    )


@pytest.mark.unit
def test_explicit_deny_blocks_attack_path_even_with_structural_edge() -> None:
    snap = _base_public_ec2_with_role(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::secret-bucket*",
                },
            ]
        }
    )
    result = AttackPathGraphEngine().analyze(snap, [])
    assert result.attack_paths == []


@pytest.mark.unit
def test_conditional_iam_policy_produces_potential_path_not_confirmed() -> None:
    snap = _base_public_ec2_with_role(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::secret-bucket/*",
                    "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-12345"}},
                }
            ]
        }
    )
    result = AttackPathGraphEngine().analyze(snap, [])
    assert len(result.attack_paths) == 1
    path = result.attack_paths[0]
    assert path.entry_uid == "i-pub"
    assert path.target_uid == "arn:aws:s3:::secret-bucket"
    assert path.confidence == Confidence.POTENTIAL
    assert path.steps[-1].condition.status == ConditionStatus.CONDITIONAL
    assert path.steps[-1].condition.explicit_deny_checked is True
    assert result.path_membership_by_uid["i-pub"] == ConditionStatus.CONDITIONAL
    assert result.blast_radius_by_uid["i-pub"] == 1
