import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cloudsentinel.db.models import ScanModel


def list_scans(
    session: Session,
    *,
    environment_id: uuid.UUID | None = None,
    status: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> tuple[list[ScanModel], int]:
    base = select(ScanModel)
    count_stmt = select(func.count()).select_from(ScanModel)

    if environment_id is not None:
        base = base.where(ScanModel.environment_id == environment_id)
        count_stmt = count_stmt.where(ScanModel.environment_id == environment_id)
    if status is not None:
        base = base.where(ScanModel.status == status)
        count_stmt = count_stmt.where(ScanModel.status == status)

    total = int(session.scalar(count_stmt) or 0)
    rows = list(
        session.scalars(
            base.order_by(ScanModel.started_at.desc()).limit(limit).offset(offset)
        ).all()
    )
    return rows, total


def get_scan(session: Session, scan_id: uuid.UUID) -> ScanModel | None:
    return session.get(ScanModel, scan_id)
