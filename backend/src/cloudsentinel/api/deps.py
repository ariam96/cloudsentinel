import uuid
from collections.abc import Callable, Generator
from typing import Annotated

from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from cloudsentinel.api.errors import AppError
from cloudsentinel.config import Settings
from cloudsentinel.db.models import UserModel
from cloudsentinel.detection.engine import DetectionEngine
from cloudsentinel.domain import UserRole
from cloudsentinel.services.auth_service import AuthenticationError, AuthService
from cloudsentinel.services.scan_service import ScanService

_BEARER_SCHEME = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_db(request: Request) -> Generator[Session, None, None]:
    session: Session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def get_auth_service(request: Request) -> AuthService:
    service: AuthService = request.app.state.auth_service
    return service


def get_scan_service(request: Request) -> ScanService:
    service: ScanService = request.app.state.scan_service
    return service


def get_detection_engine(request: Request) -> DetectionEngine:
    engine: DetectionEngine = request.app.state.detection_engine
    return engine


def get_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_BEARER_SCHEME)],
    session: Annotated[Session, Depends(get_db)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserModel:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            title="Unauthorized",
            detail="Missing Bearer authentication token.",
        )

    try:
        payload = auth_service.decode_access_token(credentials.credentials)
        user_id = uuid.UUID(str(payload["sub"]))
    except (AuthenticationError, ValueError) as exc:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            title="Unauthorized",
            detail="Invalid or expired authentication token.",
        ) from exc

    user = session.get(UserModel, user_id)
    if user is None or not user.is_active:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            title="Unauthorized",
            detail="User session is no longer active.",
        )
    return user


def require_roles(*allowed_roles: UserRole) -> Callable[[UserModel], UserModel]:
    allowed_values = {r.value for r in allowed_roles}

    def _checker(user: Annotated[UserModel, Depends(get_current_user)]) -> UserModel:
        if user.role not in allowed_values:
            raise AppError(
                status_code=status.HTTP_403_FORBIDDEN,
                title="Forbidden",
                detail="Your account role does not permit this action.",
            )
        return user

    return _checker
