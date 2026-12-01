"""Authentication, session refresh, and admin user provisioning endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from cloudsentinel.api.deps import (
    get_app_settings,
    get_auth_service,
    get_client_ip,
    get_current_user,
    get_db,
    require_roles,
)
from cloudsentinel.api.errors import AppError
from cloudsentinel.api.schemas.auth import (
    CreateUserRequest,
    LoginRequest,
    TokenResponse,
    UserResponse,
)
from cloudsentinel.config import Settings
from cloudsentinel.db.models import UserModel
from cloudsentinel.domain import UserRole
from cloudsentinel.services.auth_service import AuthenticationError, AuthService, ConflictError

REFRESH_COOKIE_NAME = "cs_refresh_token"

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_refresh_cookie(response: Response, *, token: str, settings: Settings) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.refresh_token_expire_days * 86400,
        path=f"{settings.api_v1_prefix}/auth",
    )


def _clear_refresh_cookie(response: Response, *, settings: Settings) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path=f"{settings.api_v1_prefix}/auth",
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )


@router.post("/login", response_model=TokenResponse)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    session: Annotated[Session, Depends(get_db)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Sign in with email/password and issue a JWT plus HttpOnly refresh cookie."""
    try:
        pair = auth_service.authenticate(
            session,
            email=str(body.email),
            password=body.password,
            ip_address=get_client_ip(request),
        )
    except AuthenticationError as exc:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            title="Authentication Failed",
            detail=str(exc),
        ) from exc

    _set_refresh_cookie(response, token=pair.refresh_token, settings=settings)
    return TokenResponse(
        access_token=pair.access_token,
        expires_in=pair.expires_in_seconds,
        user=UserResponse.model_validate(pair.user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_session(
    request: Request,
    response: Response,
    session: Annotated[Session, Depends(get_db)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Rotate the HttpOnly refresh cookie and issue a fresh short-lived access token."""
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw_refresh:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            title="Unauthorized",
            detail="Missing refresh session cookie.",
        )

    try:
        pair = auth_service.rotate_refresh_token(
            session,
            raw_refresh_token=raw_refresh,
            ip_address=get_client_ip(request),
        )
    except AuthenticationError as exc:
        _clear_refresh_cookie(response, settings=settings)
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            title="Session Expired",
            detail=str(exc),
        ) from exc

    _set_refresh_cookie(response, token=pair.refresh_token, settings=settings)
    return TokenResponse(
        access_token=pair.access_token,
        expires_in=pair.expires_in_seconds,
        user=UserResponse.model_validate(pair.user),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    session: Annotated[Session, Depends(get_db)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    current_user: Annotated[UserModel, Depends(get_current_user)],
) -> None:
    """Revoke the active refresh token and clear session cookies."""
    auth_service.revoke_refresh_token(
        session,
        raw_refresh_token=request.cookies.get(REFRESH_COOKIE_NAME),
        user_id=current_user.id,
        ip_address=get_client_ip(request),
    )
    _clear_refresh_cookie(response, settings=settings)


@router.get("/me", response_model=UserResponse)
def get_me(current_user: Annotated[UserModel, Depends(get_current_user)]) -> UserResponse:
    """Return the authenticated user's profile and RBAC role."""
    return UserResponse.model_validate(current_user)


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    body: CreateUserRequest,
    request: Request,
    session: Annotated[Session, Depends(get_db)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    admin_user: Annotated[UserModel, Depends(require_roles(UserRole.ADMIN))],
) -> UserResponse:
    """Provision a new platform user (admin role required)."""
    try:
        user = auth_service.create_user(
            session,
            email=str(body.email),
            full_name=body.full_name,
            password=body.password,
            role=body.role,
            actor_id=admin_user.id,
            ip_address=get_client_ip(request),
        )
    except ConflictError as exc:
        raise AppError(
            status_code=status.HTTP_409_CONFLICT,
            title="Conflict",
            detail=str(exc),
        ) from exc

    return UserResponse.model_validate(user)
