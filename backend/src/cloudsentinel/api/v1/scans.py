"""Scan execution and history endpoints."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from cloudsentinel.api.deps import (
    get_client_ip,
    get_current_user,
    get_db,
    get_scan_service,
    require_roles,
)
from cloudsentinel.api.errors import AppError
from cloudsentinel.api.schemas.dashboard import ScanComparisonResponse
from cloudsentinel.api.schemas.scans import ScanListResponse, ScanResponse, ScanTriggerRequest
from cloudsentinel.db.models import UserModel
from cloudsentinel.db.repositories.environments import get_environment
from cloudsentinel.db.repositories.scans import get_scan, list_scans
from cloudsentinel.domain import ScanStatus, UserRole
from cloudsentinel.services.dashboard_service import compare_scans
from cloudsentinel.services.scan_service import ScanService, UnsupportedEnvironmentModeError

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("", response_model=ScanListResponse)
def get_scans(
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
    environment_id: uuid.UUID | None = None,
    scan_status: Annotated[ScanStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScanListResponse:
    rows, total = list_scans(
        session,
        environment_id=environment_id,
        status=scan_status.value if scan_status is not None else None,
        limit=limit,
        offset=offset,
    )
    return ScanListResponse(
        items=[ScanResponse.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def trigger_scan(
    body: ScanTriggerRequest,
    request: Request,
    session: Annotated[Session, Depends(get_db)],
    scan_service: Annotated[ScanService, Depends(get_scan_service)],
    actor: Annotated[UserModel, Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST))],
) -> ScanResponse:
    """Execute a posture scan against the selected environment."""
    env = get_environment(session, body.environment_id)
    if env is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Environment Not Found",
            detail=f"Environment '{body.environment_id}' does not exist.",
        )

    try:
        scan = scan_service.run_scan(
            session,
            environment=env,
            triggered_by=actor.id,
            ip_address=get_client_ip(request),
        )
    except UnsupportedEnvironmentModeError as exc:
        raise AppError(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            title="Provider Not Available",
            detail=str(exc),
        ) from exc

    return ScanResponse.model_validate(scan)


@router.get("/compare", response_model=ScanComparisonResponse)
def compare_two_scans(
    baseline_id: uuid.UUID,
    target_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> ScanComparisonResponse:
    baseline = get_scan(session, baseline_id)
    if baseline is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Baseline Scan Not Found",
            detail=f"Scan '{baseline_id}' does not exist.",
        )
    target = get_scan(session, target_id)
    if target is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Target Scan Not Found",
            detail=f"Scan '{target_id}' does not exist.",
        )
    return compare_scans(session, baseline=baseline, target=target)


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan_detail(
    scan_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> ScanResponse:
    scan = get_scan(session, scan_id)
    if scan is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Scan Not Found",
            detail=f"Scan '{scan_id}' does not exist.",
        )
    return ScanResponse.model_validate(scan)
