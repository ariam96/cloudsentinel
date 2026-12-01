"""Integration tests for Demo discovery, scan execution, and resource inventory APIs."""

import pytest
from fastapi.testclient import TestClient

ADMIN_EMAIL = "admin@cloudsentinel.dev"
ADMIN_PASSWORD = "ChangeMe-DevOnly-123!"


def _admin_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.mark.integration
def test_demo_scan_and_resource_inventory_filtering(api_client: TestClient) -> None:
    headers = _admin_headers(api_client)

    scenarios_resp = api_client.get("/api/v1/environments/demo-scenarios", headers=headers)
    assert scenarios_resp.status_code == 200
    assert scenarios_resp.json()["scenarios"] == ["secure_baseline", "vulnerable_enterprise"]

    envs_resp = api_client.get("/api/v1/environments", headers=headers)
    assert envs_resp.status_code == 200
    envs = envs_resp.json()
    vuln_env = next(e for e in envs if e["demo_scenario"] == "vulnerable_enterprise")

    # Trigger scan on vulnerable enterprise fixture
    scan_resp = api_client.post(
        "/api/v1/scans",
        headers=headers,
        json={"environment_id": vuln_env["id"]},
    )
    assert scan_resp.status_code == 201
    scan = scan_resp.json()
    assert scan["status"] == "completed"
    assert scan["total_resources"] == 27
    scan_id = scan["id"]

    # Fetch scan detail and paginated scan listing
    assert api_client.get(f"/api/v1/scans/{scan_id}", headers=headers).status_code == 200
    scan_list = api_client.get("/api/v1/scans", headers=headers)
    assert scan_list.status_code == 200
    assert scan_list.json()["total"] == 1

    # Query inventory with type, region, public flag, search, and pagination
    all_res = api_client.get(f"/api/v1/scans/{scan_id}/resources?limit=100", headers=headers)
    assert all_res.status_code == 200
    assert all_res.json()["total"] == 27

    ec2_res = api_client.get(
        f"/api/v1/scans/{scan_id}/resources?type=ec2_instance&is_public=true", headers=headers
    )
    assert ec2_res.status_code == 200
    assert ec2_res.json()["total"] == 1
    bastion = ec2_res.json()["items"][0]
    assert bastion["resource_uid"] == "i-0a1b2c3d4e5f0001"

    eu_res = api_client.get(f"/api/v1/scans/{scan_id}/resources?region=eu-west-1", headers=headers)
    assert eu_res.status_code == 200
    assert eu_res.json()["total"] == 2

    search_res = api_client.get(f"/api/v1/scans/{scan_id}/resources?q=pii", headers=headers)
    assert search_res.status_code == 200
    assert search_res.json()["total"] == 1
    assert search_res.json()["items"][0]["name"] == "prod-customer-pii-data"

    # Fetch full detail for the public EC2 instance and verify its neighbor relationships
    detail_resp = api_client.get(
        f"/api/v1/scans/{scan_id}/resources/{bastion['id']}", headers=headers
    )
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["attributes"]["public_ip"] == "54.210.42.19"
    rel_types = {(r["direction"], r["relationship_type"]) for r in detail["relationships"]}
    assert ("outgoing", "IN_SUBNET") in rel_types
    assert ("outgoing", "MEMBER_OF_SG") in rel_types
    assert ("outgoing", "ATTACHED_TO") in rel_types
    assert ("incoming", "ATTACHED_TO") in rel_types


@pytest.mark.integration
def test_aws_environment_registration_and_graceful_unconfigured_scan_error(
    api_client: TestClient,
) -> None:
    headers = _admin_headers(api_client)
    create_resp = api_client.post(
        "/api/v1/environments",
        headers=headers,
        json={
            "name": "AWS Staging ReadOnly",
            "mode": "aws",
            "aws_account_id": "123456789012",
            "aws_role_arn": "arn:aws:iam::123456789012:role/CloudSentinelReadOnly",
            "regions": ["us-east-1", "eu-west-1"],
        },
    )
    assert create_resp.status_code == 201
    env_id = create_resp.json()["id"]

    # Attempting to scan before live AWS collectors are wired returns 501 and records failed scan
    scan_resp = api_client.post(
        "/api/v1/scans",
        headers=headers,
        json={"environment_id": env_id},
    )
    assert scan_resp.status_code == 501
    assert scan_resp.headers["content-type"].startswith("application/problem+json")

    scans = api_client.get(f"/api/v1/scans?environment_id={env_id}", headers=headers).json()
    assert scans["total"] == 1
    assert scans["items"][0]["status"] == "failed"
    assert scans["items"][0]["error_message"] is not None
