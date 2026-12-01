import json
from pathlib import Path

import pytest

from cloudsentinel.detection.engine import DetectionEngine
from cloudsentinel.discovery.demo_provider import DemoResourceProvider
from cloudsentinel.graph.engine import AttackPathGraphEngine
from cloudsentinel.scoring.engine import DefaultRiskScoringEngine

FIXTURES_DIR = (
    Path(__file__).resolve().parents[2] / "src" / "cloudsentinel" / "discovery" / "fixtures"
)


@pytest.mark.unit
def test_risk_scoring_separates_vulnerable_and_secure_posture_deterministically() -> None:
    det = DetectionEngine()
    graph = AttackPathGraphEngine()
    scorer = DefaultRiskScoringEngine()

    vuln_snap = DemoResourceProvider("vulnerable_enterprise").discover([])
    vuln_findings = det.run(vuln_snap)
    vuln_graph = graph.analyze(vuln_snap, vuln_findings)
    vuln_res_scores = scorer.score_resources(vuln_snap, vuln_findings, vuln_graph)
    vuln_posture = scorer.score_posture(vuln_res_scores, vuln_graph.attack_paths, vuln_findings)

    vuln_expected = json.loads(
        (FIXTURES_DIR / "vulnerable_enterprise" / "expected_results.json").read_text("utf-8")
    )
    assert vuln_posture.score <= vuln_expected["expected_posture_score_max"]
    assert vuln_posture.grade in {"D", "F"}
    assert len(vuln_posture.breakdown.components) >= 4

    # Public bastion EC2 must outscore the private internal worker EC2.
    bastion_score = vuln_res_scores["i-0a1b2c3d4e5f0001"].final_score
    worker_score = vuln_res_scores["i-0a1b2c3d4e5f0002"].final_score
    assert bastion_score > worker_score
    assert bastion_score >= 60.0

    # Attack paths receive deterministic [0, 100] scores with component breakdowns.
    for path in vuln_graph.attack_paths:
        pb = scorer.score_attack_path(path, vuln_res_scores)
        assert 0.0 <= pb.final_score <= 100.0
        assert len(pb.components) == 5

    # Reproducibility check
    vuln_posture_repeat = scorer.score_posture(
        scorer.score_resources(vuln_snap, vuln_findings, vuln_graph),
        vuln_graph.attack_paths,
        vuln_findings,
    )
    assert vuln_posture_repeat == vuln_posture

    # Secure baseline must score >= 95 (Grade A)
    sec_snap = DemoResourceProvider("secure_baseline").discover([])
    sec_findings = det.run(sec_snap)
    sec_graph = graph.analyze(sec_snap, sec_findings)
    sec_res_scores = scorer.score_resources(sec_snap, sec_findings, sec_graph)
    sec_posture = scorer.score_posture(sec_res_scores, sec_graph.attack_paths, sec_findings)
    sec_expected = json.loads(
        (FIXTURES_DIR / "secure_baseline" / "expected_results.json").read_text("utf-8")
    )
    assert sec_posture.score >= sec_expected["expected_posture_score_min"]
    assert sec_posture.grade == "A"
