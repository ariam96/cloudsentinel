import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from cloudsentinel.api.deps import get_current_user, get_db
from cloudsentinel.api.errors import AppError
from cloudsentinel.api.schemas.graph import (
    AttackPathDetailResponse,
    AttackPathListResponse,
    AttackPathResourceRef,
    AttackPathSummaryResponse,
    GraphEdgeResponse,
    GraphNodeResponse,
    ScanGraphResponse,
)
from cloudsentinel.db.models import AttackPathModel, ResourceModel, UserModel
from cloudsentinel.db.repositories.attack_paths import (
    get_attack_path,
    get_scan_graph_entities,
    list_scan_attack_paths,
)
from cloudsentinel.db.repositories.scans import get_scan
from cloudsentinel.domain import (
    ConditionStatus,
    Confidence,
    EdgeType,
    ResourceType,
    Sensitivity,
    Severity,
)
from cloudsentinel.graph.transitions import INTERNET_NODE_UID

router = APIRouter(tags=["attack-paths"])


def _to_res_ref(res: ResourceModel) -> AttackPathResourceRef:
    return AttackPathResourceRef(
        id=res.id,
        resource_uid=res.resource_uid,
        resource_type=ResourceType(res.resource_type),
        name=res.name,
        region=res.region,
    )


def _to_path_summary(
    row: AttackPathModel,
    resources: dict[uuid.UUID, ResourceModel],
) -> AttackPathSummaryResponse:
    return AttackPathSummaryResponse(
        id=row.id,
        scan_id=row.scan_id,
        path_hash=row.path_hash,
        title=row.title,
        severity=Severity(row.severity),
        confidence=Confidence(row.confidence),
        risk_score=float(row.risk_score),
        hop_count=row.hop_count,
        entry_resource=_to_res_ref(resources[row.entry_resource_id]),
        target_resource=_to_res_ref(resources[row.target_resource_id]),
        summary=row.summary,
        created_at=row.created_at,
    )


@router.get("/scans/{scan_id}/attack-paths", response_model=AttackPathListResponse)
def get_scan_attack_paths(
    scan_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
    min_severity: Severity | None = None,
    confidence: Confidence | None = None,
    target_type: ResourceType | None = None,
) -> AttackPathListResponse:
    if get_scan(session, scan_id) is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Scan Not Found",
            detail=f"Scan '{scan_id}' does not exist.",
        )

    rows, resources = list_scan_attack_paths(
        session,
        scan_id=scan_id,
        min_severity=min_severity,
        confidence=confidence.value if confidence is not None else None,
        target_type=target_type.value if target_type is not None else None,
    )
    items = [_to_path_summary(r, resources) for r in rows]
    return AttackPathListResponse(items=items, total=len(items))


@router.get("/attack-paths/{path_id}", response_model=AttackPathDetailResponse)
def get_attack_path_detail(
    path_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> AttackPathDetailResponse:
    row, resources = get_attack_path(session, path_id)
    if row is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Attack Path Not Found",
            detail=f"Attack path '{path_id}' does not exist.",
        )
    summary = _to_path_summary(row, resources)
    return AttackPathDetailResponse(
        **summary.model_dump(),
        steps=list(row.steps),
        finding_ids=list(row.finding_ids),
        score_breakdown=dict(row.score_breakdown),
    )


def _virtual_node(uid: str) -> GraphNodeResponse:
    is_inet = uid == INTERNET_NODE_UID
    label = (
        "Public Internet (0.0.0.0/0)"
        if is_inet
        else f"External AWS Account ({uid.rsplit(':', 1)[-1]})"
    )
    return GraphNodeResponse(
        id=uid,
        resource_id=None,
        resource_uid=uid,
        label=label,
        resource_type=ResourceType.INTERNET if is_inet else ResourceType.EXTERNAL_ACCOUNT,
        region="external",
        is_public=True,
        sensitivity=Sensitivity.LOW,
        risk_score=0.0,
        finding_count=0,
        in_attack_path=True,
        is_virtual=True,
    )


@router.get("/scans/{scan_id}/graph", response_model=ScanGraphResponse)
def get_scan_graph(
    scan_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
    mode: Annotated[Literal["attack_paths", "full_topology"], Query()] = "attack_paths",
    path_id: uuid.UUID | None = None,
) -> ScanGraphResponse:
    if get_scan(session, scan_id) is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Scan Not Found",
            detail=f"Scan '{scan_id}' does not exist.",
        )

    resources, relationships, attack_paths, finding_counts = get_scan_graph_entities(
        session, scan_id
    )
    res_by_id = {r.id: r for r in resources}
    res_by_uid = {r.resource_uid: r for r in resources}

    highlighted_triples: set[tuple[str, str, str]] = set()
    highlighted_nodes: set[str] = set()
    if path_id is not None:
        selected = next((p for p in attack_paths if p.id == path_id), None)
        if selected is None:
            raise AppError(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Attack Path Not Found",
                detail=f"Attack path '{path_id}' does not belong to scan '{scan_id}'.",
            )
        for step in selected.steps:
            src = str(step["source_uid"])
            dst = str(step["target_uid"])
            etype = str(step["edge_type"])
            highlighted_triples.add((src, dst, etype))
            highlighted_nodes.add(src)
            highlighted_nodes.add(dst)

    path_node_uids: set[str] = set()
    edge_map: dict[tuple[str, str, str], GraphEdgeResponse] = {}
    virtual_nodes: dict[str, GraphNodeResponse] = {}

    # Project every attack-path step first (includes virtual origin transitions + step explanations).
    for ap in attack_paths:
        for step in ap.steps:
            src = str(step["source_uid"])
            dst = str(step["target_uid"])
            etype = str(step["edge_type"])
            cond = step.get("condition", {})
            cond_status = str(cond.get("status", "confirmed"))

            path_node_uids.add(src)
            path_node_uids.add(dst)
            if src not in res_by_uid and src not in virtual_nodes:
                virtual_nodes[src] = _virtual_node(src)

            key = (src, dst, etype)
            if key not in edge_map:
                edge_map[key] = GraphEdgeResponse(
                    id=f"{src}->{etype}->{dst}",
                    source=src,
                    target=dst,
                    edge_type=EdgeType(etype),
                    is_exploitable=True,
                    condition_status=ConditionStatus(cond_status),
                    label=etype.replace("_", " ").title(),
                    in_highlighted_path=key in highlighted_triples,
                    metadata={
                        "explanation": step.get("explanation", ""),
                        "condition": cond,
                    },
                )

    if mode == "full_topology":
        for rel in relationships:
            src_res = res_by_id.get(rel.source_resource_id)
            dst_res = res_by_id.get(rel.target_resource_id)
            if src_res is None or dst_res is None:
                continue
            key = (src_res.resource_uid, dst_res.resource_uid, rel.relationship_type)
            if key in edge_map:
                continue
            edge_map[key] = GraphEdgeResponse(
                id=str(rel.id),
                source=src_res.resource_uid,
                target=dst_res.resource_uid,
                edge_type=EdgeType(rel.relationship_type),
                is_exploitable=rel.is_exploitable,
                condition_status=ConditionStatus(rel.condition_status),
                label=rel.relationship_type.replace("_", " ").title(),
                in_highlighted_path=key in highlighted_triples,
                metadata=dict(rel.edge_metadata),
            )

    nodes: list[GraphNodeResponse] = list(virtual_nodes.values())
    for res in resources:
        in_path = res.resource_uid in path_node_uids
        if mode == "attack_paths" and not in_path:
            continue
        nodes.append(
            GraphNodeResponse(
                id=res.resource_uid,
                resource_id=res.id,
                resource_uid=res.resource_uid,
                label=res.name,
                resource_type=ResourceType(res.resource_type),
                region=res.region,
                is_public=res.is_public,
                sensitivity=Sensitivity(res.sensitivity),
                risk_score=float(res.risk_score),
                finding_count=finding_counts.get(res.id, 0),
                in_attack_path=in_path,
                is_virtual=False,
            )
        )

    return ScanGraphResponse(
        scan_id=scan_id,
        mode=mode,
        highlighted_path_id=path_id,
        attack_path_count=len(attack_paths),
        nodes=nodes,
        edges=list(edge_map.values()),
    )
