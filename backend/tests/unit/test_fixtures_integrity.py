"""Validation tests ensuring synthetic AWS demo fixtures are complete and self-consistent."""

import json
from pathlib import Path

import pytest

from cloudsentinel.domain import DiscoverySnapshot, EnvironmentMode, ResourceType

FIXTURES_DIR = (
    Path(__file__).resolve().parents[2] / "src" / "cloudsentinel" / "discovery" / "fixtures"
)


@pytest.mark.unit
@pytest.mark.parametrize("scenario", ["vulnerable_enterprise", "secure_baseline"])
def test_fixture_snapshot_validates_and_covers_all_aws_resource_types(scenario: str) -> None:
    snapshot_path = FIXTURES_DIR / scenario / "snapshot.json"
    assert snapshot_path.is_file(), f"Missing fixture file: {snapshot_path}"

    raw = json.loads(snapshot_path.read_text(encoding="utf-8"))
    snapshot = DiscoverySnapshot.model_validate(raw)

    assert snapshot.mode == EnvironmentMode.DEMO
    assert len(snapshot.resources) > 0

    uids = [r.resource_uid for r in snapshot.resources]
    assert len(uids) == len(set(uids)), f"Duplicate resource_uid in {scenario}"

    uid_set = set(uids)
    present_types = {r.resource_type for r in snapshot.resources}
    missing_types = ResourceType.core_aws_types() - present_types
    assert not missing_types, f"{scenario} missing core AWS resource types: {missing_types}"

    for rel in snapshot.relationships:
        assert rel.source_uid in uid_set, f"Dangling source_uid {rel.source_uid} in {scenario}"
        assert rel.target_uid in uid_set, f"Dangling target_uid {rel.target_uid} in {scenario}"


@pytest.mark.unit
def test_vulnerable_enterprise_expected_results_reference_real_resources() -> None:
    snapshot = DiscoverySnapshot.model_validate(
        json.loads((FIXTURES_DIR / "vulnerable_enterprise" / "snapshot.json").read_text("utf-8"))
    )
    expected = json.loads(
        (FIXTURES_DIR / "vulnerable_enterprise" / "expected_results.json").read_text("utf-8")
    )

    uid_set = {r.resource_uid for r in snapshot.resources}
    assert len(expected["expected_rule_matches"]) >= 12
    assert len(expected["expected_attack_paths"]) >= 4

    for match in expected["expected_rule_matches"]:
        assert match["resource_uid"] in uid_set

    for path in expected["expected_attack_paths"]:
        assert path["entry_uid"] in uid_set
        assert path["target_uid"] in uid_set


@pytest.mark.unit
def test_secure_baseline_expected_results_enforce_clean_posture() -> None:
    expected = json.loads(
        (FIXTURES_DIR / "secure_baseline" / "expected_results.json").read_text("utf-8")
    )
    assert expected["expected_max_critical"] == 0
    assert expected["expected_max_high"] == 0
    assert expected["expected_attack_path_count"] == 0
    assert expected["expected_posture_score_min"] >= 95.0
