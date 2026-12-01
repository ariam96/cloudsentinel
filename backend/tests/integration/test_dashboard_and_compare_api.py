import pytest
from fastapi.testclient import TestClient

ADMIN_EMAIL = "admin@cloudsentinel.dev"
ADMIN_PASSWORD = "ChangeMe-DevOnly-123!"


def _admin_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.mark.integration
def test_dashboard_summary_trends_comparison_and_remediation_payloads(
    api_client: TestClient,
) -> None:
    headers = _admin_headers(api_client)

    # Empty state before any scan completes
    empty_dash = api_client.get("/api/v1/dashboard/summary", headers=headers)
    assert empty_dash.status_code == 200
    assert empty_dash.json()["scan"] is None

    envs = api_client.get("/api/v1/environments", headers=headers).json()
    vuln_env = next(e for e in envs if e["demo_scenario"] == "vulnerable_enterprise")
    sec_env = next(e for e in envs if e["demo_scenario"] == "secure_baseline")

    vuln_scan = api_client.post(
        "/api/v1/scans", headers=headers, json={"environment_id": vuln_env["id"]}
    ).json()
    assert vuln_scan["posture_score"] is not None
    assert vuln_scan["posture_score"] <= 40.0

    sec_scan = api_client.post(
        "/api/v1/scans", headers=headers, json={"environment_id": sec_env["id"]}
    ).json()
    assert sec_scan["posture_score"] >= 95.0

    # Dashboard summary for the vulnerable scan
    dash = api_client.get(
        f"/api/v1/dashboard/summary?scan_id={vuln_scan['id']}", headers=headers
    ).json()
    assert dash["posture_grade"] in {"D", "F"}
    assert dash["total_resources"] == 27
    assert dash["confirmed_finding_count"] >= 10
    assert dash["potential_finding_count"] >= 1
    assert len(dash["top_vulnerable_resources"]) >= 3
    assert len(dash["critical_attack_paths"]) >= 4
    assert len(dash["recent_scans"]) == 2
    assert dash["critical_attack_paths"][0]["risk_score"] > 50.0

    # Verify finding detail includes populated advisory remediation
    findings = api_client.get(
        f"/api/v1/scans/{vuln_scan['id']}/findings?rule_id=CS-S3-001", headers=headers
    ).json()["items"]
    assert len(findings) == 1
    detail = api_client.get(f"/api/v1/findings/{findings[0]['id']}", headers=headers).json()
    assert detail["remediation"]["advisory_only"] is True
    assert "put-public-access-block" in detail["remediation"]["aws_cli_command"]
    assert "aws_s3_bucket_public_access_block" in detail["remediation"]["terraform_snippet"]

    # Posture trends across scans
    trends = api_client.get("/api/v1/dashboard/trends", headers=headers).json()
    assert len(trends["points"]) == 2
    assert trends["points"][0]["scan_id"] == vuln_scan["id"]
    assert trends["points"][1]["scan_id"] == sec_scan["id"]

    # Side-by-side comparison (vulnerable baseline -> secure target)
    comp_resp = api_client.get(
        f"/api/v1/scans/compare?baseline_id={vuln_scan['id']}&target_id={sec_scan['id']}",
        headers=headers,
    )
    assert comp_resp.status_code == 200
    comp = comp_resp.json()
    assert comp["posture_score_delta"] >= 55.0
    assert comp["attack_path_delta"] <= -4
    assert len(comp["resolved_findings"]) >= 14
    assert comp["new_findings"] == []
    assert len(comp["eliminated_attack_paths"]) >= 4
    assert comp["new_attack_paths"] == []
