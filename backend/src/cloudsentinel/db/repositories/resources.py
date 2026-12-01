import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from cloudsentinel.db.models import ResourceModel, ResourceRelationshipModel


def list_scan_resources(
    session: Session,
    *,
    scan_id: uuid.UUID,
    resource_type: str | None = None,
    region: str | None = None,
    is_public: bool | None = None,
    min_risk: float | None = None,
    search_query: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[ResourceModel], int]:
    base = select(ResourceModel).where(ResourceModel.scan_id == scan_id)
    count_stmt = (
        select(func.count()).select_from(ResourceModel).where(ResourceModel.scan_id == scan_id)
    )

    if resource_type is not None:
        base = base.where(ResourceModel.resource_type == resource_type)
        count_stmt = count_stmt.where(ResourceModel.resource_type == resource_type)
    if region is not None:
        base = base.where(ResourceModel.region == region)
        count_stmt = count_stmt.where(ResourceModel.region == region)
    if is_public is not None:
        base = base.where(ResourceModel.is_public == is_public)
        count_stmt = count_stmt.where(ResourceModel.is_public == is_public)
    if min_risk is not None:
        base = base.where(ResourceModel.risk_score >= min_risk)
        count_stmt = count_stmt.where(ResourceModel.risk_score >= min_risk)
    if search_query:
        pattern = f"%{search_query.strip()}%"
        cond = or_(ResourceModel.name.ilike(pattern), ResourceModel.resource_uid.ilike(pattern))
        base = base.where(cond)
        count_stmt = count_stmt.where(cond)

    total = int(session.scalar(count_stmt) or 0)
    rows = list(
        session.scalars(
            base.order_by(ResourceModel.risk_score.desc(), ResourceModel.name.asc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return rows, total


def get_scan_resource(
    session: Session,
    *,
    scan_id: uuid.UUID,
    resource_id: uuid.UUID,
) -> ResourceModel | None:
    stmt = select(ResourceModel).where(
        ResourceModel.scan_id == scan_id,
        ResourceModel.id == resource_id,
    )
    return session.scalar(stmt)


def get_resource_neighbors(
    session: Session,
    *,
    scan_id: uuid.UUID,
    resource_id: uuid.UUID,
) -> tuple[
    list[ResourceRelationshipModel],
    list[ResourceRelationshipModel],
    dict[uuid.UUID, ResourceModel],
]:
    outgoing = list(
        session.scalars(
            select(ResourceRelationshipModel).where(
                ResourceRelationshipModel.scan_id == scan_id,
                ResourceRelationshipModel.source_resource_id == resource_id,
            )
        ).all()
    )
    incoming = list(
        session.scalars(
            select(ResourceRelationshipModel).where(
                ResourceRelationshipModel.scan_id == scan_id,
                ResourceRelationshipModel.target_resource_id == resource_id,
            )
        ).all()
    )

    neighbor_ids = {e.target_resource_id for e in outgoing} | {
        e.source_resource_id for e in incoming
    }
    neighbors: dict[uuid.UUID, ResourceModel] = {}
    if neighbor_ids:
        rows = session.scalars(
            select(ResourceModel).where(ResourceModel.id.in_(neighbor_ids))
        ).all()
        neighbors = {r.id: r for r in rows}

    return outgoing, incoming, neighbors
