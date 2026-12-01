"""Unit tests for secure configuration guards and log secret redaction."""

import pytest
from pydantic import SecretStr, ValidationError

from cloudsentinel.config import Settings
from cloudsentinel.logging_config import REDACTED, redact_sensitive_processor


@pytest.mark.unit
@pytest.mark.security
def test_production_rejects_default_jwt_secret() -> None:
    with pytest.raises(ValidationError, match="CLOUDSENTINEL_JWT_SECRET_KEY"):
        Settings(
            env="production",
            database_url="postgresql+psycopg://u:p@localhost:5432/cs",
            bootstrap_admin_password=SecretStr("StrongProdPassword-999!"),
            cookie_secure=True,
        )


@pytest.mark.unit
@pytest.mark.security
def test_production_rejects_insecure_cookies_and_wildcard_cors() -> None:
    with pytest.raises(ValidationError, match="CLOUDSENTINEL_COOKIE_SECURE"):
        Settings(
            env="production",
            database_url="postgresql+psycopg://u:p@localhost:5432/cs",
            jwt_secret_key=SecretStr("x" * 48),
            bootstrap_admin_password=SecretStr("StrongProdPassword-999!"),
            cookie_secure=False,
        )

    with pytest.raises(ValidationError, match="wildcard"):
        Settings(
            env="production",
            database_url="postgresql+psycopg://u:p@localhost:5432/cs",
            jwt_secret_key=SecretStr("x" * 48),
            bootstrap_admin_password=SecretStr("StrongProdPassword-999!"),
            cookie_secure=True,
            CLOUDSENTINEL_CORS_ORIGINS="*",
        )


@pytest.mark.unit
@pytest.mark.security
def test_production_rejects_sqlite_and_accepts_hardened_config() -> None:
    with pytest.raises(ValidationError, match="PostgreSQL"):
        Settings(
            env="production",
            database_url="sqlite:///./prod.db",
            jwt_secret_key=SecretStr("x" * 48),
            bootstrap_admin_password=SecretStr("StrongProdPassword-999!"),
            cookie_secure=True,
        )

    cfg = Settings(
        env="production",
        database_url="postgresql+psycopg://u:p@db.internal:5432/cloudsentinel",
        jwt_secret_key=SecretStr("z" * 48),
        bootstrap_admin_password=SecretStr("StrongProdPassword-999!"),
        cookie_secure=True,
        CLOUDSENTINEL_CORS_ORIGINS="https://cloudsentinel.example.com",
    )
    assert cfg.env == "production"
    assert cfg.cors_origins == ["https://cloudsentinel.example.com"]


@pytest.mark.unit
@pytest.mark.security
def test_log_redaction_strips_sensitive_keys_and_patterns() -> None:
    fake_aws_key = "AKIAIOSFODNN7EXAMPLE"
    event = {
        "event": "auth_debug",
        "password": "SuperSecretPassword!",
        "nested": {
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "safe_field": "ec2-instance-id",
        },
        "message": f"Discovered stray key {fake_aws_key} and Bearer abc.def.ghi",
    }

    cleaned = redact_sensitive_processor(None, "info", dict(event))
    assert cleaned["password"] == REDACTED
    assert cleaned["nested"]["authorization"] == REDACTED
    assert cleaned["nested"]["aws_secret_access_key"] == REDACTED
    assert cleaned["nested"]["safe_field"] == "ec2-instance-id"
    assert fake_aws_key not in cleaned["message"]
    assert "abc.def.ghi" not in cleaned["message"]
    assert REDACTED in cleaned["message"]
