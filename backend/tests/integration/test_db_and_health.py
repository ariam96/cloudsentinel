"""Integration tests for Alembic migrations, ORM constraints, and FastAPI foundation."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from cloudsentinel.db.base import Base
from cloudsentinel.db.models import EnvironmentModel, ResourceModel, ScanModel
from cloudsentinel.db.session import create_db_engine

BACKEND_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.integration
def test_alembic_upgrade_downgrade_upgrade_cycle(tmp_path: Path, test_database_url: str) -> None:
    """Verify the initial migration upgrades cleanly, downgrades fully, and re-applies."""
    db_url = (
        test_database_url
        if test_database_url.startswith("postgresql")
        else f"sqlite:///{(tmp_path / 'alembic_cycle.db').as_posix()}"
    )

    engine = create_db_engine(db_url)
    try:
        # Start from a clean schema regardless of prior test fixtures on shared Postgres DBs.
        Base.metadata.drop_all(bind=engine)
        with engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS alembic_version"))

        alembic_cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
        alembic_cfg.set_main_option("sqlalchemy.url", db_url)

        command.upgrade(alembic_cfg, "head")
        tables = set(inspect(engine).get_table_names())
        expected_tables = {
            "users",
            "refresh_tokens",
            "environments",
            "scans",
            "resources",
            "resource_relationships",
            "findings",
            "attack_paths",
            "audit_logs",
            "alembic_version",
        }
        assert expected_tables.issubset(tables)

        command.downgrade(alembic_cfg, "base")
        remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
        assert not (expected_tables - {"alembic_version"}).intersection(remaining)

        command.upgrade(alembic_cfg, "head")
    finally:
        engine.dispose()


@pytest.mark.integration
def test_resource_unique_constraint_per_scan(db_session: Session) -> None:
    env = EnvironmentModel(
        name="demo-constraint-test",
        mode="demo",
        regions=["us-east-1"],
        demo_scenario="secure_baseline",
    )
    db_session.add(env)
    db_session.flush()

    scan = ScanModel(environment_id=env.id, status="running")
    db_session.add(scan)
    db_session.flush()

    r1 = ResourceModel(
        scan_id=scan.id,
        resource_uid="i-00001",
        resource_type="ec2_instance",
        name="host-1",
        region="us-east-1",
        account_id="111122223333",
    )
    r2 = ResourceModel(
        scan_id=scan.id,
        resource_uid="i-00001",
        resource_type="ec2_instance",
        name="host-1-dup",
        region="us-east-1",
        account_id="111122223333",
    )
    db_session.add_all([r1, r2])
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


@pytest.mark.integration
def test_health_endpoints_and_security_headers(api_client: TestClient) -> None:
    live = api_client.get("/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"
    assert live.headers["X-Content-Type-Options"] == "nosniff"
    assert live.headers["X-Frame-Options"] == "DENY"
    assert "X-Request-ID" in live.headers

    ready = api_client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready", "database": "connected"}


@pytest.mark.integration
def test_not_found_returns_rfc7807_problem_details(api_client: TestClient) -> None:
    resp = api_client.get("/api/v1/does-not-exist")
    assert resp.status_code == 404
    assert resp.headers["content-type"].startswith("application/problem+json")
    body = resp.json()
    assert body["status"] == 404
    assert "request_id" in body
    assert "detail" in body
