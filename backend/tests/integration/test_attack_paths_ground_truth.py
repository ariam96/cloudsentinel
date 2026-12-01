import json
from pathlib import Path

import pytest

from cloudsentinel.detection.engine import DetectionEngine
from cloudsentinel.discovery.demo_provider import DemoResourceProvider
from cloudsentinel.domain import Severity
from cloudsentinel.graph.engine import AttackPathGraphEngine

FIXTURES_DIR = (
    Path(__file__).resolve().parents[2] / "src" / "cloudsentinel" / "discovery" / "fixtures"
)


@pytest.mark.integration
def test_attack_path_engine_matches_vulnerable_enterprise_ground_truth() -> None:
    snapshot = DemoResourceProvider("vulnerable_enterprise").discover([])
    expected = json.loads(
        (FIXTURES_DIR / "vulnerable_enterprise" / "expected_results.json").read_text("utf-8")
    )

    findings = DetectionEngine().run(snapshot)
    graph_result = AttackPathGraphEngine().analyze(snapshot, findings)

    assert len(graph_result.attack_paths) >= len(expected["expected_attack_paths"])

    for exp_path in expected["expected_attack_paths"]:
        min_sev = Severity(exp_path["min_severity"])
        matched = [
            p
            for p in graph_result.attack_paths
            if p.entry_uid == exp_path["entry_uid"]
            and p.target_uid == exp_path["target_uid"]
            and p.severity.rank >= min_sev.rank
        ]
        assert matched, f"Expected attack path not found: {exp_path}"
        best = matched[0]
        assert best.hop_count >= 1
        assert all(step.explanation and step.condition.evidence for step in best.steps)

    # Private worker EC2 and its Explicit-Deny role must never appear in any attack path.
    for path in graph_result.attack_paths:
        uids = {path.entry_uid, path.target_uid, *path.intermediate_uids}
        assert "i-0a1b2c3d4e5f0002" not in uids
        assert "arn:aws:iam::111122223333:role/worker-readonly-role" not in uids


@pytest.mark.integration
def test_attack_path_engine_finds_zero_paths_on_secure_baseline() -> None:
    snapshot = DemoResourceProvider("secure_baseline").discover([])
    findings = DetectionEngine().run(snapshot)
    graph_result = AttackPathGraphEngine().analyze(snapshot, findings)
    assert graph_result.attack_paths == []
