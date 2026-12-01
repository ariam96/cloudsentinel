"""Unit tests for the offline DemoResourceProvider."""

import pytest

from cloudsentinel.discovery.demo_provider import (
    DemoResourceProvider,
    UnknownDemoScenarioError,
    list_available_demo_scenarios,
)
from cloudsentinel.domain import EnvironmentMode, ResourceType


@pytest.mark.unit
def test_list_available_scenarios() -> None:
    assert list_available_demo_scenarios() == ["secure_baseline", "vulnerable_enterprise"]


@pytest.mark.unit
def test_demo_provider_loads_full_vulnerable_snapshot() -> None:
    provider = DemoResourceProvider("vulnerable_enterprise")
    snapshot = provider.discover([])
    assert snapshot.mode == EnvironmentMode.DEMO
    assert snapshot.account_id == "111122223333"
    assert len(snapshot.resources) == 27
    assert len(snapshot.relationships) == 22
    present_types = {r.resource_type for r in snapshot.resources}
    assert ResourceType.core_aws_types().issubset(present_types)


@pytest.mark.unit
def test_demo_provider_filters_by_region_and_prunes_dangling_edges() -> None:
    provider = DemoResourceProvider("vulnerable_enterprise")
    snapshot = provider.discover(["us-east-1"])
    regions_seen = {r.region for r in snapshot.resources}
    assert regions_seen == {"us-east-1", "global"}

    kept_uids = {r.resource_uid for r in snapshot.resources}
    assert "arn:aws:s3:::prod-public-reports-bucket" not in kept_uids
    assert "arn:aws:lambda:eu-west-1:111122223333:function:invoice-export-fn" not in kept_uids
    for rel in snapshot.relationships:
        assert rel.source_uid in kept_uids
        assert rel.target_uid in kept_uids


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize("bad_scenario", ["../secret", "../../etc/passwd", "nonexistent", ""])
def test_demo_provider_rejects_unknown_or_traversal_scenarios(bad_scenario: str) -> None:
    with pytest.raises(UnknownDemoScenarioError):
        DemoResourceProvider(bad_scenario)
