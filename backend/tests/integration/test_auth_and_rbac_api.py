"""Integration tests covering authentication, cookie refresh rotation, RBAC, and audit logs."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from cloudsentinel.api.v1.auth import REFRESH_COOKIE_NAME
from cloudsentinel.db.models import AuditLogModel

ADMIN_EMAIL = "admin@cloudsentinel.dev"
ADMIN_PASSWORD = "ChangeMe-DevOnly-123!"


def _login(client: TestClient, email: str, password: str) -> dict[str, object]:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


@pytest.mark.integration
@pytest.mark.security
def test_unauthenticated_requests_are_rejected(api_client: TestClient) -> None:
    for path in ("/api/v1/auth/me", "/api/v1/environments", "/api/v1/scans"):
        resp = api_client.get(path)
        assert resp.status_code == 401
        assert resp.headers["content-type"].startswith("application/problem+json")


@pytest.mark.integration
@pytest.mark.security
def test_login_refresh_and_logout_lifecycle(
    api_client: TestClient,
    db_session: Session,
) -> None:
    bad = api_client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "wrong-password"}
    )
    assert bad.status_code == 401

    login_resp = api_client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
    )
    assert login_resp.status_code == 200
    assert REFRESH_COOKIE_NAME in login_resp.cookies
    token = login_resp.json()["access_token"]

    me = api_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == ADMIN_EMAIL
    assert me.json()["role"] == "admin"

    refresh = api_client.post("/api/v1/auth/refresh")
    assert refresh.status_code == 200
    new_token = refresh.json()["access_token"]
    assert new_token != token

    logout = api_client.post(
        "/api/v1/auth/logout", headers={"Authorization": f"Bearer {new_token}"}
    )
    assert logout.status_code == 204

    refresh_after_logout = api_client.post("/api/v1/auth/refresh")
    assert refresh_after_logout.status_code == 401

    actions = set(db_session.scalars(select(AuditLogModel.action)).all())
    assert {"auth.login_failed", "auth.login", "auth.refresh", "auth.logout"}.issubset(actions)


@pytest.mark.integration
@pytest.mark.security
def test_rbac_enforcement_across_admin_analyst_viewer(api_client: TestClient) -> None:
    admin_token = str(_login(api_client, ADMIN_EMAIL, ADMIN_PASSWORD)["access_token"])
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Provision analyst and viewer accounts as admin
    for email, role in (("analyst@example.com", "analyst"), ("viewer@example.com", "viewer")):
        r = api_client.post(
            "/api/v1/auth/users",
            headers=admin_headers,
            json={
                "email": email,
                "full_name": f"Test {role.title()}",
                "password": "StrongRolePassword-123!",
                "role": role,
            },
        )
        assert r.status_code == 201

    viewer_token = str(
        _login(api_client, "viewer@example.com", "StrongRolePassword-123!")["access_token"]
    )
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    analyst_token = str(
        _login(api_client, "analyst@example.com", "StrongRolePassword-123!")["access_token"]
    )
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    # Viewer can read environments, cannot create environments or users
    assert api_client.get("/api/v1/environments", headers=viewer_headers).status_code == 200
    assert (
        api_client.post(
            "/api/v1/environments",
            headers=viewer_headers,
            json={"name": "Viewer Env", "mode": "demo", "demo_scenario": "secure_baseline"},
        ).status_code
        == 403
    )
    assert (
        api_client.post(
            "/api/v1/auth/users",
            headers=viewer_headers,
            json={
                "email": "nope@example.com",
                "full_name": "Nope",
                "password": "StrongPassword-999!",
                "role": "viewer",
            },
        ).status_code
        == 403
    )

    # Analyst can create environments and trigger scans, but cannot create users
    env_resp = api_client.post(
        "/api/v1/environments",
        headers=analyst_headers,
        json={"name": "Analyst Demo Env", "mode": "demo", "demo_scenario": "secure_baseline"},
    )
    assert env_resp.status_code == 201
    env_id = env_resp.json()["id"]

    assert (
        api_client.post(
            "/api/v1/scans",
            headers=viewer_headers,
            json={"environment_id": env_id},
        ).status_code
        == 403
    )
    assert (
        api_client.post(
            "/api/v1/scans",
            headers=analyst_headers,
            json={"environment_id": env_id},
        ).status_code
        == 201
    )
    assert (
        api_client.post(
            "/api/v1/auth/users",
            headers=analyst_headers,
            json={
                "email": "nope2@example.com",
                "full_name": "Nope",
                "password": "StrongPassword-999!",
                "role": "viewer",
            },
        ).status_code
        == 403
    )
