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
def test_attack_paths_and_graph_projection_endpoints(api_client: TestClient) -> None:
    headers = _admin_headers(api_client)
    envs = api_client.get("/api/v1/environments", headers=headers).json()
    vuln_env = next(e for e in envs if e["demo_scenario"] == "vulnerable_enterprise")
    sec_env = next(e for e in envs if e["demo_scenario"] == "secure_baseline")

    vuln_scan = api_client.post(
        "/api/v1/scans", headers=headers, json={"environment_id": vuln_env["id"]}
    ).json()
    assert vuln_scan["attack_path_count"] >= 4
    scan_id = vuln_scan["id"]

    paths_resp = api_client.get(f"/api/v1/scans/{scan_id}/attack-paths", headers=headers)
    assert paths_resp.status_code == 200
    paths = paths_resp.json()["items"]
    assert len(paths) == vuln_scan["attack_path_count"]
    assert paths[0]["severity"] == "critical"

    # Filter by target_type=s3_bucket and min_severity=critical
    s3_crit = api_client.get(
        f"/api/v1/scans/{scan_id}/attack-paths?target_type=s3_bucket&min_severity=critical",
        headers=headers,
    )
    assert s3_crit.status_code == 200
    assert s3_crit.json()["total"] >= 1
    first_path_id = s3_crit.json()["items"][0]["id"]

    # Fetch path detail and verify steps + linked findings
    detail_resp = api_client.get(f"/api/v1/attack-paths/{first_path_id}", headers=headers)
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert len(detail["steps"]) >= 1
    assert len(detail["finding_ids"]) >= 1

    # Fetch React Flow graph projection (attack_paths mode with path highlight)
    graph_resp = api_client.get(
        f"/api/v1/scans/{scan_id}/graph?mode=attack_paths&path_id={first_path_id}",
        headers=headers,
    )
    assert graph_resp.status_code == 200
    graph = graph_resp.json()
    assert graph["mode"] == "attack_paths"
    assert any(n["is_virtual"] for n in graph["nodes"])
    assert any(e["in_highlighted_path"] for e in graph["edges"])

    # Fetch full_topology mode — must include all 27 discovered resources plus virtual origins
    full_graph = api_client.get(
        f"/api/v1/scans/{scan_id}/graph?mode=full_topology", headers=headers
    ).json()
    non_virtual = [n for n in full_graph["nodes"] if not n["is_virtual"]]
    assert len(non_virtual) == 27

    # Secure baseline must have 0 attack paths
    sec_scan = api_client.post(
        "/api/v1/scans", headers=headers, json={"environment_id": sec_env["id"]}
    ).json()
    assert sec_scan["attack_path_count"] == 0
    sec_paths = api_client.get(
        f"/api/v1/scans/{sec_scan['id']}/attack-paths", headers=headers
    ).json()
    assert sec_paths["total"] == 0
