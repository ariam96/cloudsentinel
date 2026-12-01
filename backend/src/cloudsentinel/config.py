"""Secure, environment-driven application configuration."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_DEFAULT_JWT_SECRET = "dev-only-change-me-before-any-non-local-use-32chars"  # noqa: S105  # nosec B105
_DEV_DEFAULT_ADMIN_PASSWORD = "ChangeMe-DevOnly-123!"  # noqa: S105  # nosec B105


class Settings(BaseSettings):
    """Typed application settings with production security fail-fast guards."""

    model_config = SettingsConfigDict(
        env_prefix="CLOUDSENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: Literal["development", "test", "production"] = "development"
    app_name: str = "CloudSentinel"
    api_v1_prefix: str = "/api/v1"

    database_url: str = Field(
        default="sqlite:///./cloudsentinel_dev.db",
        description="SQLAlchemy database URL (PostgreSQL 16 in production/Docker).",
    )

    jwt_secret_key: SecretStr = Field(default=SecretStr(_DEV_DEFAULT_JWT_SECRET))
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=120)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=30)
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"

    bootstrap_admin_email: str = "admin@cloudsentinel.local"
    bootstrap_admin_password: SecretStr = Field(default=SecretStr(_DEV_DEFAULT_ADMIN_PASSWORD))

    cors_origins_raw: str = Field(
        default="http://localhost:5173,http://localhost:3000,http://localhost:8080",
        alias="CLOUDSENTINEL_CORS_ORIGINS",
    )

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_json: bool = True

    @property
    def cors_origins(self) -> list[str]:
        """Parsed list of allowed CORS origins."""
        return [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]

    @model_validator(mode="after")
    def validate_production_safety(self) -> "Settings":
        """Fail fast if unsafe defaults are configured in production mode."""
        if self.env != "production":
            return self

        secret_val = self.jwt_secret_key.get_secret_value()
        if secret_val == _DEV_DEFAULT_JWT_SECRET or len(secret_val) < 32:
            raise ValueError(
                "Production mode requires CLOUDSENTINEL_JWT_SECRET_KEY to be a "
                "non-default secret of at least 32 characters."
            )

        admin_pwd = self.bootstrap_admin_password.get_secret_value()
        if admin_pwd == _DEV_DEFAULT_ADMIN_PASSWORD or len(admin_pwd) < 12:
            raise ValueError(
                "Production mode requires CLOUDSENTINEL_BOOTSTRAP_ADMIN_PASSWORD to be "
                "changed from the development default and be at least 12 characters."
            )

        if not self.cookie_secure:
            raise ValueError("Production mode requires CLOUDSENTINEL_COOKIE_SECURE=true.")

        if "*" in self.cors_origins:
            raise ValueError("Production mode forbids wildcard '*' in CLOUDSENTINEL_CORS_ORIGINS.")

        if self.database_url.startswith("sqlite"):
            raise ValueError(
                "Production mode requires PostgreSQL; SQLite is restricted to dev/test."
            )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
