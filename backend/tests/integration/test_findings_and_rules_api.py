import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from cloudsentinel.db.models import AuditLogModel

ADMIN_EMAIL = "admin@cloudsentinel.dev"
ADMIN_PASSWORD = "ChangeMe-DevOnly-123!"


def _login_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.mark.integration
def test_scan_populates_findings_and_supports_filtering_and_triage(
    api_client: TestClient,
    db_session: Session,
) -> None:
    headers = _login_headers(api_client, ADMIN_EMAIL, ADMIN_PASSWORD)

    rules_resp = api_client.get("/api/v1/rules", headers=headers)
    assert rules_resp.status_code == 200
    assert len(rules_resp.json()) >= 20

    envs = api_client.get("/api/v1/environments", headers=headers).json()
    vuln_env = next(e for e in envs if e["demo_scenario"] == "vulnerable_enterprise")
    sec_env = next(e for e in envs if e["demo_scenario"] == "secure_baseline")

    vuln_scan = api_client.post(
        "/api/v1/scans", headers=headers, json={"environment_id": vuln_env["id"]}
    ).json()
    assert vuln_scan["critical_count"] >= 4
    assert vuln_scan["high_count"] >= 4

    sec_scan = api_client.post(
        "/api/v1/scans", headers=headers, json={"environment_id": sec_env["id"]}
    ).json()
    assert sec_scan["critical_count"] == 0
    assert sec_scan["high_count"] == 0

    scan_id = vuln_scan["id"]
    all_findings = api_client.get(f"/api/v1/scans/{scan_id}/findings?limit=100", headers=headers)
    assert all_findings.status_code == 200
    items = all_findings.json()["items"]
    assert len(items) >= 14
    # Results are sorted highest severity first.
    assert items[0]["severity"] == "critical"

    potential_resp = api_client.get(
        f"/api/v1/scans/{scan_id}/findings?confidence=potential", headers=headers
    )
    assert potential_resp.status_code == 200
    assert potential_resp.json()["total"] >= 1
    assert all(f["confidence"] == "potential" for f in potential_resp.json()["items"])

    iam_resp = api_client.get(
        f"/api/v1/scans/{scan_id}/findings?category=iam&rule_id=CS-IAM-001", headers=headers
    )
    assert iam_resp.status_code == 200
    assert iam_resp.json()["total"] == 1
    finding_id = iam_resp.json()["items"][0]["id"]

    detail = api_client.get(f"/api/v1/findings/{finding_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["evidence"]["policy_arn"].endswith("FullWildcardAdminPolicy")

    # Viewer cannot mutate finding status; admin/analyst can.
    api_client.post(
        "/api/v1/auth/users",
        headers=headers,
        json={
            "email": "viewer-findings@example.com",
            "full_name": "Viewer",
            "password": "StrongViewerPassword-123!",
            "role": "viewer",
        },
    )
    viewer_headers = _login_headers(
        api_client, "viewer-findings@example.com", "StrongViewerPassword-123!"
    )
    assert (
        api_client.patch(
            f"/api/v1/findings/{finding_id}/status",
            headers=viewer_headers,
            json={"status": "acknowledged"},
        ).status_code
        == 403
    )

    patch_resp = api_client.patch(
        f"/api/v1/findings/{finding_id}/status",
        headers=headers,
        json={"status": "acknowledged", "note": "Ticket SEC-101 opened"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "acknowledged"

    audit_rows = list(
        db_session.scalars(
            select(AuditLogModel).where(AuditLogModel.action == "finding.status_update")
        ).all()
    )
    assert len(audit_rows) == 1
