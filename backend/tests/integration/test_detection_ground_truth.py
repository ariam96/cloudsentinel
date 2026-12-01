import json
from pathlib import Path

import pytest

from cloudsentinel.detection.engine import DetectionEngine
from cloudsentinel.discovery.demo_provider import DemoResourceProvider
from cloudsentinel.domain import Severity

FIXTURES_DIR = (
    Path(__file__).resolve().parents[2] / "src" / "cloudsentinel" / "discovery" / "fixtures"
)


@pytest.mark.integration
def test_detection_engine_matches_vulnerable_enterprise_ground_truth() -> None:
    snapshot = DemoResourceProvider("vulnerable_enterprise").discover([])
    expected = json.loads(
        (FIXTURES_DIR / "vulnerable_enterprise" / "expected_results.json").read_text("utf-8")
    )

    findings = DetectionEngine().run(snapshot)
    assert len(findings) >= expected["expected_min_findings"]

    actual_index = {(f.rule_id, f.resource_uid): f for f in findings}

    for item in expected["expected_rule_matches"]:
        key = (item["rule_id"], item["resource_uid"])
        assert key in actual_index, f"Expected finding missing: {key}"
        assert actual_index[key].confidence.value == item["confidence"]
        assert actual_index[key].evidence, f"Finding {key} must include supporting evidence"

    for fp in expected["forbidden_false_positives"]:
        key = (fp["rule_id"], fp["resource_uid"])
        assert key not in actual_index, f"False positive triggered: {key}"


@pytest.mark.integration
def test_detection_engine_produces_zero_high_or_critical_on_secure_baseline() -> None:
    snapshot = DemoResourceProvider("secure_baseline").discover([])
    expected = json.loads(
        (FIXTURES_DIR / "secure_baseline" / "expected_results.json").read_text("utf-8")
    )

    findings = DetectionEngine().run(snapshot)
    critical = [f for f in findings if f.severity == Severity.CRITICAL]
    high = [f for f in findings if f.severity == Severity.HIGH]
    assert len(critical) <= expected["expected_max_critical"]
    assert len(high) <= expected["expected_max_high"]
    assert findings == []
