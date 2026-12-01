import uuid

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, joinedload

from cloudsentinel.db.models import FindingModel, ResourceModel

_SEVERITY_ORDER = case(
    (FindingModel.severity == "critical", 5),
    (FindingModel.severity == "high", 4),
    (FindingModel.severity == "medium", 3),
    (FindingModel.severity == "low", 2),
    (FindingModel.severity == "informational", 1),
    else_=0,
)


def list_scan_findings(
    session: Session,
    *,
    scan_id: uuid.UUID,
    severity: str | None = None,
    category: str | None = None,
    confidence: str | None = None,
    status: str | None = None,
    rule_id: str | None = None,
    resource_id: uuid.UUID | None = None,
    search_query: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[FindingModel], int]:
    base = (
        select(FindingModel)
        .options(joinedload(FindingModel.resource))
        .where(FindingModel.scan_id == scan_id)
    )
    count_stmt = (
        select(func.count()).select_from(FindingModel).where(FindingModel.scan_id == scan_id)
    )

    if severity is not None:
        base = base.where(FindingModel.severity == severity)
        count_stmt = count_stmt.where(FindingModel.severity == severity)
    if category is not None:
        base = base.where(FindingModel.category == category)
        count_stmt = count_stmt.where(FindingModel.category == category)
    if confidence is not None:
        base = base.where(FindingModel.confidence == confidence)
        count_stmt = count_stmt.where(FindingModel.confidence == confidence)
    if status is not None:
        base = base.where(FindingModel.status == status)
        count_stmt = count_stmt.where(FindingModel.status == status)
    if rule_id is not None:
        base = base.where(FindingModel.rule_id == rule_id)
        count_stmt = count_stmt.where(FindingModel.rule_id == rule_id)
    if resource_id is not None:
        base = base.where(FindingModel.resource_id == resource_id)
        count_stmt = count_stmt.where(FindingModel.resource_id == resource_id)
    if search_query:
        pattern = f"%{search_query.strip()}%"
        base = base.join(ResourceModel, FindingModel.resource_id == ResourceModel.id)
        count_stmt = count_stmt.join(ResourceModel, FindingModel.resource_id == ResourceModel.id)
        cond = or_(
            FindingModel.title.ilike(pattern),
            FindingModel.rule_id.ilike(pattern),
            FindingModel.description.ilike(pattern),
            ResourceModel.name.ilike(pattern),
            ResourceModel.resource_uid.ilike(pattern),
        )
        base = base.where(cond)
        count_stmt = count_stmt.where(cond)

    total = int(session.scalar(count_stmt) or 0)
    rows = list(
        session.scalars(
            base.order_by(_SEVERITY_ORDER.desc(), FindingModel.rule_id.asc(), FindingModel.id.asc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return rows, total


def get_finding(session: Session, finding_id: uuid.UUID) -> FindingModel | None:
    stmt = (
        select(FindingModel)
        .options(joinedload(FindingModel.resource))
        .where(FindingModel.id == finding_id)
    )
    return session.scalar(stmt)
