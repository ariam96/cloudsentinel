import uuid

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from cloudsentinel.db.models import (
    AttackPathModel,
    FindingModel,
    ResourceModel,
    ResourceRelationshipModel,
)
from cloudsentinel.domain import Severity

_SEVERITY_ORDER = case(
    (AttackPathModel.severity == "critical", 5),
    (AttackPathModel.severity == "high", 4),
    (AttackPathModel.severity == "medium", 3),
    (AttackPathModel.severity == "low", 2),
    (AttackPathModel.severity == "informational", 1),
    else_=0,
)


def list_scan_attack_paths(
    session: Session,
    *,
    scan_id: uuid.UUID,
    min_severity: Severity | None = None,
    confidence: str | None = None,
    target_type: str | None = None,
) -> tuple[list[AttackPathModel], dict[uuid.UUID, ResourceModel]]:
    stmt = select(AttackPathModel).where(AttackPathModel.scan_id == scan_id)

    if min_severity is not None:
        allowed_sevs = [s.value for s in Severity if s.rank >= min_severity.rank]
        stmt = stmt.where(AttackPathModel.severity.in_(allowed_sevs))
    if confidence is not None:
        stmt = stmt.where(AttackPathModel.confidence == confidence)
    if target_type is not None:
        stmt = stmt.join(
            ResourceModel, AttackPathModel.target_resource_id == ResourceModel.id
        ).where(ResourceModel.resource_type == target_type)

    rows = list(
        session.scalars(
            stmt.order_by(
                AttackPathModel.risk_score.desc(),
                _SEVERITY_ORDER.desc(),
                AttackPathModel.hop_count.asc(),
                AttackPathModel.title.asc(),
            )
        ).all()
    )

    res_ids = {r.entry_resource_id for r in rows} | {r.target_resource_id for r in rows}
    resources: dict[uuid.UUID, ResourceModel] = {}
    if res_ids:
        res_rows = session.scalars(select(ResourceModel).where(ResourceModel.id.in_(res_ids))).all()
        resources = {r.id: r for r in res_rows}
    return rows, resources


def get_attack_path(
    session: Session, path_id: uuid.UUID
) -> tuple[AttackPathModel | None, dict[uuid.UUID, ResourceModel]]:
    row = session.get(AttackPathModel, path_id)
    if row is None:
        return None, {}
    res_rows = session.scalars(
        select(ResourceModel).where(
            ResourceModel.id.in_([row.entry_resource_id, row.target_resource_id])
        )
    ).all()
    return row, {r.id: r for r in res_rows}


def get_scan_graph_entities(
    session: Session,
    scan_id: uuid.UUID,
) -> tuple[
    list[ResourceModel],
    list[ResourceRelationshipModel],
    list[AttackPathModel],
    dict[uuid.UUID, int],
]:
    resources = list(
        session.scalars(select(ResourceModel).where(ResourceModel.scan_id == scan_id)).all()
    )
    relationships = list(
        session.scalars(
            select(ResourceRelationshipModel).where(ResourceRelationshipModel.scan_id == scan_id)
        ).all()
    )
    attack_paths = list(
        session.scalars(
            select(AttackPathModel)
            .where(AttackPathModel.scan_id == scan_id)
            .order_by(AttackPathModel.risk_score.desc(), _SEVERITY_ORDER.desc())
        ).all()
    )
    count_rows = session.execute(
        select(FindingModel.resource_id, func.count(FindingModel.id))
        .where(FindingModel.scan_id == scan_id)
        .group_by(FindingModel.resource_id)
    ).all()
    finding_counts = {res_id: int(cnt) for res_id, cnt in count_rows}
    return resources, relationships, attack_paths, finding_counts
