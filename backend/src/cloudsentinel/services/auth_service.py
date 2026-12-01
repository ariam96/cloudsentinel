import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import structlog
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from sqlalchemy import select
from sqlalchemy.orm import Session

from cloudsentinel.config import Settings
from cloudsentinel.db.models import EnvironmentModel, RefreshTokenModel, UserModel
from cloudsentinel.domain import EnvironmentMode, UserRole
from cloudsentinel.services.audit_service import record_audit_event

logger = structlog.get_logger(__name__)

_PASSWORD_HASHER = PasswordHasher()


class AuthenticationError(Exception):
    pass


class ConflictError(Exception):
    pass


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in_seconds: int
    user: UserModel


def hash_password(plain_password: str) -> str:
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def hash_refresh_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class AuthService:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def create_access_token(self, user: UserModel) -> tuple[str, int]:
        now = datetime.now(UTC)
        ttl_seconds = self._settings.access_token_expire_minutes * 60
        payload: dict[str, Any] = {
            "sub": str(user.id),
            "email": user.email,
            "role": user.role,
            "type": "access",
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        }
        encoded = jwt.encode(
            payload,
            self._settings.jwt_secret_key.get_secret_value(),
            algorithm=self._settings.jwt_algorithm,
        )
        return encoded, ttl_seconds

    def decode_access_token(self, token: str) -> dict[str, Any]:
        try:
            payload = jwt.decode(
                token,
                self._settings.jwt_secret_key.get_secret_value(),
                algorithms=[self._settings.jwt_algorithm],
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError("Invalid or expired access token.") from exc

        if payload.get("type") != "access" or not payload.get("sub"):
            raise AuthenticationError("Malformed access token.")
        return dict(payload)

    def _issue_token_pair(self, session: Session, user: UserModel) -> TokenPair:
        access_token, ttl_seconds = self.create_access_token(user)
        raw_refresh = secrets.token_urlsafe(48)
        refresh_row = RefreshTokenModel(
            user_id=user.id,
            token_hash=hash_refresh_token(raw_refresh),
            expires_at=datetime.now(UTC) + timedelta(days=self._settings.refresh_token_expire_days),
        )
        session.add(refresh_row)
        return TokenPair(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_in_seconds=ttl_seconds,
            user=user,
        )

    def authenticate(
        self,
        session: Session,
        *,
        email: str,
        password: str,
        ip_address: str | None = None,
    ) -> TokenPair:
        normalized_email = email.strip().lower()
        user = session.scalar(select(UserModel).where(UserModel.email == normalized_email))

        if user is None or not user.is_active or not verify_password(password, user.password_hash):
            record_audit_event(
                session,
                action="auth.login_failed",
                user_id=user.id if user is not None else None,
                ip_address=ip_address,
                metadata={"email": normalized_email},
            )
            session.commit()
            raise AuthenticationError("Invalid email or password.")

        user.last_login_at = datetime.now(UTC)
        pair = self._issue_token_pair(session, user)
        record_audit_event(
            session,
            action="auth.login",
            user_id=user.id,
            target_type="user",
            target_id=str(user.id),
            ip_address=ip_address,
        )
        session.commit()
        return pair

    def rotate_refresh_token(
        self,
        session: Session,
        *,
        raw_refresh_token: str,
        ip_address: str | None = None,
    ) -> TokenPair:
        """Rotate an active refresh token; reject and log attempts to reuse a revoked token."""
        digest = hash_refresh_token(raw_refresh_token)
        token_row = session.scalar(
            select(RefreshTokenModel).where(RefreshTokenModel.token_hash == digest)
        )
        if token_row is None:
            raise AuthenticationError("Invalid refresh session.")

        now = datetime.now(UTC)
        if token_row.revoked_at is not None:
            logger.warning("refresh_token_reuse_detected", user_id=str(token_row.user_id))
            record_audit_event(
                session,
                action="auth.refresh_reuse_detected",
                user_id=token_row.user_id,
                ip_address=ip_address,
            )
            session.commit()
            raise AuthenticationError("Refresh session has been revoked.")

        if _as_utc(token_row.expires_at) <= now:
            raise AuthenticationError("Refresh session has expired.")

        user = session.get(UserModel, token_row.user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("User account is inactive.")

        token_row.revoked_at = now
        pair = self._issue_token_pair(session, user)
        record_audit_event(
            session,
            action="auth.refresh",
            user_id=user.id,
            ip_address=ip_address,
        )
        session.commit()
        return pair

    def revoke_refresh_token(
        self,
        session: Session,
        *,
        raw_refresh_token: str | None,
        user_id: uuid.UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        if raw_refresh_token:
            digest = hash_refresh_token(raw_refresh_token)
            token_row = session.scalar(
                select(RefreshTokenModel).where(RefreshTokenModel.token_hash == digest)
            )
            if token_row is not None and token_row.revoked_at is None:
                token_row.revoked_at = datetime.now(UTC)
                user_id = user_id or token_row.user_id

        record_audit_event(
            session,
            action="auth.logout",
            user_id=user_id,
            ip_address=ip_address,
        )
        session.commit()

    def create_user(
        self,
        session: Session,
        *,
        email: str,
        full_name: str,
        password: str,
        role: UserRole,
        actor_id: uuid.UUID | None = None,
        ip_address: str | None = None,
    ) -> UserModel:
        normalized_email = email.strip().lower()
        existing = session.scalar(select(UserModel).where(UserModel.email == normalized_email))
        if existing is not None:
            raise ConflictError(f"User with email '{normalized_email}' already exists.")

        user = UserModel(
            email=normalized_email,
            full_name=full_name.strip(),
            password_hash=hash_password(password),
            role=role.value,
            is_active=True,
        )
        session.add(user)
        session.flush()
        record_audit_event(
            session,
            action="user.create",
            user_id=actor_id,
            target_type="user",
            target_id=str(user.id),
            ip_address=ip_address,
            metadata={"role": role.value},
        )
        session.commit()
        session.refresh(user)
        return user

    def ensure_bootstrap_data(self, session: Session) -> None:
        admin_email = self._settings.bootstrap_admin_email.strip().lower()
        admin = session.scalar(select(UserModel).where(UserModel.email == admin_email))
        if admin is None:
            admin = UserModel(
                email=admin_email,
                full_name="CloudSentinel Admin",
                password_hash=hash_password(
                    self._settings.bootstrap_admin_password.get_secret_value()
                ),
                role=UserRole.ADMIN.value,
                is_active=True,
            )
            session.add(admin)
            session.flush()

        default_envs = [
            {
                "name": "Demo: Vulnerable Enterprise",
                "mode": EnvironmentMode.DEMO.value,
                "aws_account_id": "111122223333",
                "regions": ["us-east-1", "eu-west-1"],
                "demo_scenario": "vulnerable_enterprise",
            },
            {
                "name": "Demo: Secure Baseline",
                "mode": EnvironmentMode.DEMO.value,
                "aws_account_id": "222233334444",
                "regions": ["us-east-1"],
                "demo_scenario": "secure_baseline",
            },
        ]
        for spec in default_envs:
            exists = session.scalar(
                select(EnvironmentModel).where(EnvironmentModel.name == spec["name"])
            )
            if exists is None:
                session.add(
                    EnvironmentModel(
                        name=str(spec["name"]),
                        mode=str(spec["mode"]),
                        aws_account_id=str(spec["aws_account_id"]),
                        regions=list(spec["regions"]),
                        demo_scenario=str(spec["demo_scenario"]),
                        created_by=admin.id,
                    )
                )
        session.commit()
