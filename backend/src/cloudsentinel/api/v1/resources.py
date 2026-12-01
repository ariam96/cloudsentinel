"""Discovered resource inventory and relationship detail endpoints."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from cloudsentinel.api.deps import get_current_user, get_db
from cloudsentinel.api.errors import AppError
from cloudsentinel.api.schemas.resources import (
    ResourceDetailResponse,
    ResourceEdgeResponse,
    ResourceListResponse,
    ResourceSummaryResponse,
)
from cloudsentinel.db.models import UserModel
from cloudsentinel.db.repositories.resources import (
    get_resource_neighbors,
    get_scan_resource,
    list_scan_resources,
)
from cloudsentinel.db.repositories.scans import get_scan
from cloudsentinel.domain import ConditionStatus, EdgeType, ResourceType, Sensitivity

router = APIRouter(prefix="/scans/{scan_id}/resources", tags=["resources"])


@router.get("", response_model=ResourceListResponse)
def get_scan_resources(
    scan_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
    resource_type: Annotated[ResourceType | None, Query(alias="type")] = None,
    region: Annotated[str | None, Query(max_length=32)] = None,
    is_public: bool | None = None,
    min_risk: Annotated[float | None, Query(ge=0.0, le=100.0)] = None,
    q: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ResourceListResponse:
    if get_scan(session, scan_id) is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Scan Not Found",
            detail=f"Scan '{scan_id}' does not exist.",
        )

    rows, total = list_scan_resources(
        session,
        scan_id=scan_id,
        resource_type=resource_type.value if resource_type is not None else None,
        region=region,
        is_public=is_public,
        min_risk=min_risk,
        search_query=q,
        limit=limit,
        offset=offset,
    )
    return ResourceListResponse(
        items=[ResourceSummaryResponse.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{resource_id}", response_model=ResourceDetailResponse)
def get_scan_resource_detail(
    scan_id: uuid.UUID,
    resource_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> ResourceDetailResponse:
    row = get_scan_resource(session, scan_id=scan_id, resource_id=resource_id)
    if row is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Resource Not Found",
            detail=f"Resource '{resource_id}' was not found in scan '{scan_id}'.",
        )

    outgoing, incoming, neighbors = get_resource_neighbors(
        session, scan_id=scan_id, resource_id=resource_id
    )
    edges: list[ResourceEdgeResponse] = []

    for edge in outgoing:
        neighbor = neighbors.get(edge.target_resource_id)
        if neighbor is None:
            continue
        edges.append(
            ResourceEdgeResponse(
                id=edge.id,
                direction="outgoing",
                relationship_type=EdgeType(edge.relationship_type),
                is_exploitable=edge.is_exploitable,
                condition_status=ConditionStatus(edge.condition_status),
                neighbor_id=neighbor.id,
                neighbor_uid=neighbor.resource_uid,
                neighbor_name=neighbor.name,
                neighbor_type=ResourceType(neighbor.resource_type),
                metadata=dict(edge.edge_metadata),
            )
        )

    for edge in incoming:
        neighbor = neighbors.get(edge.source_resource_id)
        if neighbor is None:
            continue
        edges.append(
            ResourceEdgeResponse(
                id=edge.id,
                direction="incoming",
                relationship_type=EdgeType(edge.relationship_type),
                is_exploitable=edge.is_exploitable,
                condition_status=ConditionStatus(edge.condition_status),
                neighbor_id=neighbor.id,
                neighbor_uid=neighbor.resource_uid,
                neighbor_name=neighbor.name,
                neighbor_type=ResourceType(neighbor.resource_type),
                metadata=dict(edge.edge_metadata),
            )
        )

    return ResourceDetailResponse(
        id=row.id,
        scan_id=row.scan_id,
        resource_uid=row.resource_uid,
        resource_type=ResourceType(row.resource_type),
        name=row.name,
        region=row.region,
        account_id=row.account_id,
        is_public=row.is_public,
        sensitivity=Sensitivity(row.sensitivity),
        risk_score=float(row.risk_score),
        tags=dict(row.tags),
        discovered_at=row.discovered_at,
        score_breakdown=dict(row.score_breakdown),
        attributes=dict(row.attributes),
        relationships=edges,
    )
