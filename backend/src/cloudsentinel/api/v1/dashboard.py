import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from cloudsentinel.api.deps import get_current_user, get_db
from cloudsentinel.api.errors import AppError
from cloudsentinel.api.schemas.dashboard import DashboardSummaryResponse, PostureTrendsResponse
from cloudsentinel.db.models import UserModel
from cloudsentinel.db.repositories.scans import get_scan
from cloudsentinel.services.dashboard_service import build_dashboard_summary, build_posture_trends

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
    scan_id: uuid.UUID | None = None,
) -> DashboardSummaryResponse:
    if scan_id is not None and get_scan(session, scan_id) is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Scan Not Found",
            detail=f"Scan '{scan_id}' does not exist.",
        )
    return build_dashboard_summary(session, scan_id=scan_id)


@router.get("/trends", response_model=PostureTrendsResponse)
def get_dashboard_trends(
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
    environment_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> PostureTrendsResponse:
    return build_posture_trends(session, environment_id=environment_id, limit=limit)
