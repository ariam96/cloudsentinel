import pytest

from cloudsentinel.detection.context import AnalysisContext
from cloudsentinel.detection.network_analyzer import (
    evaluate_ec2_internet_exposure,
    is_public_cidr,
    is_unrestricted_cidr,
    rule_exposes_port,
)
from cloudsentinel.domain import (
    DiscoveredResource,
    DiscoverySnapshot,
    EnvironmentMode,
    ResourceType,
)


@pytest.mark.unit
def test_cidr_and_port_helpers() -> None:
    assert is_unrestricted_cidr("0.0.0.0/0")
    assert is_unrestricted_cidr("::/0")
    assert not is_unrestricted_cidr("10.0.0.0/8")
    assert not is_unrestricted_cidr("not-a-cidr")

    assert is_public_cidr("0.0.0.0/0")
    assert is_public_cidr("54.210.42.0/24")
    assert not is_public_cidr("10.0.0.0/16")
    assert not is_public_cidr("192.168.1.0/24")

    assert rule_exposes_port(protocol="-1", from_port=None, to_port=None, target_port=22)
    assert rule_exposes_port(protocol="tcp", from_port=20, to_port=25, target_port=22)
    assert not rule_exposes_port(protocol="tcp", from_port=80, to_port=443, target_port=22)


def _make_ec2_snapshot(
    *,
    public_ip: str | None,
    has_igw_route: bool,
    sg_cidrs: list[str],
) -> DiscoverySnapshot:
    routes = [{"destination_cidr": "10.0.0.0/16", "target": "local", "state": "active"}]
    if has_igw_route:
        routes.append({"destination_cidr": "0.0.0.0/0", "target": "igw-1", "state": "active"})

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
                "routes": routes,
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
                        "cidrs": sg_cidrs,
                        "ipv6_cidrs": [],
                        "source_sgs": [],
                    }
                ],
            },
        ),
        DiscoveredResource(
            resource_uid="i-1",
            resource_type=ResourceType.EC2_INSTANCE,
            name="host-1",
            region="us-east-1",
            account_id="111122223333",
            attributes={
                "vpc_id": "vpc-1",
                "subnet_id": "subnet-1",
                "public_ip": public_ip,
                "security_group_ids": ["sg-1"],
            },
        ),
    ]
    return DiscoverySnapshot(
        environment_name="unit-net",
        mode=EnvironmentMode.DEMO,
        account_id="111122223333",
        regions=["us-east-1"],
        resources=resources,
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("public_ip", "has_igw_route", "sg_cidrs", "expected_exposed"),
    [
        ("54.1.2.3", True, ["0.0.0.0/0"], True),
        (None, True, ["0.0.0.0/0"], False),
        ("54.1.2.3", False, ["0.0.0.0/0"], False),
        ("54.1.2.3", True, ["10.0.0.0/16"], False),
    ],
)
def test_ec2_three_factor_internet_exposure(
    public_ip: str | None,
    has_igw_route: bool,
    sg_cidrs: list[str],
    expected_exposed: bool,
) -> None:
    snap = _make_ec2_snapshot(public_ip=public_ip, has_igw_route=has_igw_route, sg_cidrs=sg_cidrs)
    ctx = AnalysisContext(snap)
    ec2 = ctx.get_resource("i-1")
    assert ec2 is not None
    result = evaluate_ec2_internet_exposure(ctx, ec2)
    assert result.is_internet_exposed is expected_exposed
