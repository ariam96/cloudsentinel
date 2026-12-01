"""Shared Pytest fixtures supporting both PostgreSQL (CI) and SQLite (local)."""

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from cloudsentinel.config import Settings
from cloudsentinel.db.base import Base
from cloudsentinel.db.session import create_db_engine, create_session_factory
from cloudsentinel.main import create_app


@pytest.fixture()
def test_database_url(tmp_path: Path) -> str:
    """Use configured CI PostgreSQL URL when set, otherwise an isolated SQLite DB."""
    env_url = os.environ.get("CLOUDSENTINEL_DATABASE_URL")
    if env_url and env_url.startswith("postgresql"):
        return env_url
    return f"sqlite:///{(tmp_path / 'test_cloudsentinel.db').as_posix()}"


@pytest.fixture()
def db_engine(test_database_url: str) -> Generator[Engine, None, None]:
    """Yield a clean database engine with schema created and torn down cleanly."""
    engine = create_db_engine(test_database_url)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def db_session(db_engine: Engine) -> Generator[Session, None, None]:
    """Yield an isolated SQLAlchemy session."""
    factory = create_session_factory(db_engine)
    session = factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def api_client(test_database_url: str, db_engine: Engine) -> Generator[TestClient, None, None]:
    """Yield a FastAPI TestClient wired to the isolated test database."""
    _ = db_engine  # Ensure schema exists before requests execute
    settings = Settings(
        env="test",
        database_url=test_database_url,
        log_json=False,
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client
    app.state.engine.dispose()
