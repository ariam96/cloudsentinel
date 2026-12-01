"""Unit tests for Argon2id password hashing, JWT validation, and refresh rotation."""

import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from cloudsentinel.config import Settings
from cloudsentinel.db.models import AuditLogModel
from cloudsentinel.domain import UserRole
from cloudsentinel.services.auth_service import (
    AuthenticationError,
    AuthService,
    hash_password,
    verify_password,
)


@pytest.mark.unit
@pytest.mark.security
def test_argon2id_password_hashing_and_verification() -> None:
    hashed = hash_password("StrongTestPassword!42")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongTestPassword!42", hashed)
    assert not verify_password("WrongPassword", hashed)
    assert not verify_password("StrongTestPassword!42", "not-a-valid-hash")


@pytest.mark.unit
@pytest.mark.security
def test_jwt_validation_rejects_wrong_signing_key(db_session: Session) -> None:
    svc_a = AuthService(Settings(env="test", jwt_secret_key=SecretStr("a" * 40)))
    svc_b = AuthService(Settings(env="test", jwt_secret_key=SecretStr("b" * 40)))

    user = svc_a.create_user(
        db_session,
        email="alice@example.com",
        full_name="Alice",
        password="StrongPassword-123!",
        role=UserRole.ANALYST,
    )
    token, _ttl = svc_a.create_access_token(user)
    payload = svc_a.decode_access_token(token)
    assert payload["sub"] == str(user.id)
    assert payload["role"] == "analyst"

    with pytest.raises(AuthenticationError):
        svc_b.decode_access_token(token)


@pytest.mark.unit
@pytest.mark.security
def test_refresh_token_rotation_detects_revoked_reuse(db_session: Session) -> None:
    svc = AuthService(Settings(env="test"))
    svc.create_user(
        db_session,
        email="bob@example.com",
        full_name="Bob",
        password="StrongPassword-123!",
        role=UserRole.VIEWER,
    )
    initial = svc.authenticate(
        db_session,
        email="bob@example.com",
        password="StrongPassword-123!",
        ip_address="127.0.0.1",
    )
    rotated = svc.rotate_refresh_token(
        db_session,
        raw_refresh_token=initial.refresh_token,
        ip_address="127.0.0.1",
    )
    assert rotated.refresh_token != initial.refresh_token

    with pytest.raises(AuthenticationError, match="revoked"):
        svc.rotate_refresh_token(
            db_session,
            raw_refresh_token=initial.refresh_token,
            ip_address="127.0.0.1",
        )

    reuse_events = list(
        db_session.scalars(
            select(AuditLogModel).where(AuditLogModel.action == "auth.refresh_reuse_detected")
        ).all()
    )
    assert len(reuse_events) == 1
