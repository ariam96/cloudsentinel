import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from cloudsentinel.api.deps import get_client_ip, get_current_user, get_db, require_roles
from cloudsentinel.api.errors import AppError
from cloudsentinel.api.schemas.findings import (
    FindingDetailResponse,
    FindingListResponse,
    FindingResourceRef,
    FindingStatusUpdateRequest,
    FindingSummaryResponse,
)
from cloudsentinel.db.models import FindingModel, UserModel
from cloudsentinel.db.repositories.findings import get_finding, list_scan_findings
from cloudsentinel.db.repositories.scans import get_scan
from cloudsentinel.domain import (
    Confidence,
    FindingCategory,
    FindingStatus,
    ResourceType,
    Severity,
    UserRole,
)
from cloudsentinel.services.audit_service import record_audit_event

router = APIRouter(tags=["findings"])


def _to_resource_ref(row: FindingModel) -> FindingResourceRef:
    res = row.resource
    return FindingResourceRef(
        id=res.id,
        resource_uid=res.resource_uid,
        resource_type=ResourceType(res.resource_type),
        name=res.name,
        region=res.region,
    )


def _to_summary(row: FindingModel) -> FindingSummaryResponse:
    return FindingSummaryResponse(
        id=row.id,
        scan_id=row.scan_id,
        rule_id=row.rule_id,
        rule_name=row.rule_name,
        category=FindingCategory(row.category),
        severity=Severity(row.severity),
        confidence=Confidence(row.confidence),
        status=FindingStatus(row.status),
        title=row.title,
        resource=_to_resource_ref(row),
        created_at=row.created_at,
    )


def _to_detail(row: FindingModel) -> FindingDetailResponse:
    return FindingDetailResponse(
        id=row.id,
        scan_id=row.scan_id,
        rule_id=row.rule_id,
        rule_name=row.rule_name,
        category=FindingCategory(row.category),
        severity=Severity(row.severity),
        confidence=Confidence(row.confidence),
        status=FindingStatus(row.status),
        title=row.title,
        resource=_to_resource_ref(row),
        created_at=row.created_at,
        description=row.description,
        impact=row.impact,
        evidence=dict(row.evidence),
        remediation=dict(row.remediation),
        references=list(row.references),
    )


@router.get("/scans/{scan_id}/findings", response_model=FindingListResponse)
def get_scan_findings(
    scan_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
    severity: Severity | None = None,
    category: FindingCategory | None = None,
    confidence: Confidence | None = None,
    finding_status: Annotated[FindingStatus | None, Query(alias="status")] = None,
    rule_id: Annotated[str | None, Query(max_length=32)] = None,
    resource_id: uuid.UUID | None = None,
    q: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingListResponse:
    if get_scan(session, scan_id) is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Scan Not Found",
            detail=f"Scan '{scan_id}' does not exist.",
        )

    rows, total = list_scan_findings(
        session,
        scan_id=scan_id,
        severity=severity.value if severity is not None else None,
        category=category.value if category is not None else None,
        confidence=confidence.value if confidence is not None else None,
        status=finding_status.value if finding_status is not None else None,
        rule_id=rule_id,
        resource_id=resource_id,
        search_query=q,
        limit=limit,
        offset=offset,
    )
    return FindingListResponse(
        items=[_to_summary(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetailResponse)
def get_finding_detail(
    finding_id: uuid.UUID,
    session: Annotated[Session, Depends(get_db)],
    _user: Annotated[UserModel, Depends(get_current_user)],
) -> FindingDetailResponse:
    row = get_finding(session, finding_id)
    if row is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Finding Not Found",
            detail=f"Finding '{finding_id}' does not exist.",
        )
    return _to_detail(row)


@router.patch("/findings/{finding_id}/status", response_model=FindingDetailResponse)
def update_finding_status(
    finding_id: uuid.UUID,
    body: FindingStatusUpdateRequest,
    request: Request,
    session: Annotated[Session, Depends(get_db)],
    actor: Annotated[UserModel, Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST))],
) -> FindingDetailResponse:
    row = get_finding(session, finding_id)
    if row is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Finding Not Found",
            detail=f"Finding '{finding_id}' does not exist.",
        )

    previous_status = row.status
    row.status = body.status.value
    record_audit_event(
        session,
        action="finding.status_update",
        user_id=actor.id,
        target_type="finding",
        target_id=str(row.id),
        ip_address=get_client_ip(request),
        metadata={
            "previous_status": previous_status,
            "new_status": body.status.value,
            "note": body.note,
        },
    )
    session.commit()
    session.refresh(row)
    return _to_detail(row)
