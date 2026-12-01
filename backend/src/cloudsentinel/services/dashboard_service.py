import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from cloudsentinel.api.schemas.dashboard import (
    AttackPathDeltaItem,
    DashboardSummaryResponse,
    FindingDeltaItem,
    PostureTrendsResponse,
    ScanComparisonResponse,
    TrendPointResponse,
    VulnerableResourceSummary,
)
from cloudsentinel.api.schemas.graph import AttackPathResourceRef, AttackPathSummaryResponse
from cloudsentinel.api.schemas.scans import ScanResponse
from cloudsentinel.db.models import (
    AttackPathModel,
    EnvironmentModel,
    FindingModel,
    ResourceModel,
    ScanModel,
)
from cloudsentinel.domain import Confidence, ResourceType, ScanStatus, Sensitivity, Severity


def _to_path_summary(
    row: AttackPathModel,
    resources: dict[uuid.UUID, ResourceModel],
) -> AttackPathSummaryResponse:
    entry = resources[row.entry_resource_id]
    target = resources[row.target_resource_id]
    return AttackPathSummaryResponse(
        id=row.id,
        scan_id=row.scan_id,
        path_hash=row.path_hash,
        title=row.title,
        severity=Severity(row.severity),
        confidence=Confidence(row.confidence),
        risk_score=float(row.risk_score),
        hop_count=row.hop_count,
        entry_resource=AttackPathResourceRef(
            id=entry.id,
            resource_uid=entry.resource_uid,
            resource_type=ResourceType(entry.resource_type),
            name=entry.name,
            region=entry.region,
        ),
        target_resource=AttackPathResourceRef(
            id=target.id,
            resource_uid=target.resource_uid,
            resource_type=ResourceType(target.resource_type),
            name=target.name,
            region=target.region,
        ),
        summary=row.summary,
        created_at=row.created_at,
    )


def build_dashboard_summary(
    session: Session,
    *,
    scan_id: uuid.UUID | None = None,
) -> DashboardSummaryResponse:
    recent_scans = list(
        session.scalars(select(ScanModel).order_by(ScanModel.started_at.desc()).limit(10)).all()
    )

    active_scan: ScanModel | None
    if scan_id is not None:
        active_scan = session.get(ScanModel, scan_id)
    else:
        active_scan = session.scalar(
            select(ScanModel)
            .where(
                ScanModel.status.in_(
                    [ScanStatus.COMPLETED.value, ScanStatus.COMPLETED_WITH_WARNINGS.value]
                )
            )
            .order_by(ScanModel.started_at.desc())
            .limit(1)
        )

    if active_scan is None:
        return DashboardSummaryResponse(
            scan=None,
            environment_name=None,
            posture_score=None,
            posture_grade=None,
            posture_breakdown={},
            total_resources=0,
            public_resource_count=0,
            resources_by_type={},
            findings_by_severity={
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "informational": 0,
            },
            confirmed_finding_count=0,
            potential_finding_count=0,
            top_vulnerable_resources=[],
            critical_attack_paths=[],
            recent_scans=[ScanResponse.model_validate(s) for s in recent_scans],
        )

    env = session.get(EnvironmentModel, active_scan.environment_id)

    finding_counts_rows = session.execute(
        select(FindingModel.resource_id, func.count(FindingModel.id))
        .where(FindingModel.scan_id == active_scan.id)
        .group_by(FindingModel.resource_id)
    ).all()
    finding_counts = {res_id: int(cnt) for res_id, cnt in finding_counts_rows}

    conf_rows = session.execute(
        select(FindingModel.confidence, func.count(FindingModel.id))
        .where(FindingModel.scan_id == active_scan.id)
        .group_by(FindingModel.confidence)
    ).all()
    conf_map = {str(conf): int(cnt) for conf, cnt in conf_rows}

    top_res_rows = list(
        session.scalars(
            select(ResourceModel)
            .where(ResourceModel.scan_id == active_scan.id)
            .order_by(ResourceModel.risk_score.desc(), ResourceModel.name.asc())
            .limit(8)
        ).all()
    )
    top_vulnerable = [
        VulnerableResourceSummary(
            id=r.id,
            resource_uid=r.resource_uid,
            name=r.name,
            resource_type=ResourceType(r.resource_type),
            region=r.region,
            is_public=r.is_public,
            sensitivity=Sensitivity(r.sensitivity),
            risk_score=float(r.risk_score),
            finding_count=finding_counts.get(r.id, 0),
        )
        for r in top_res_rows
        if float(r.risk_score) > 0.0
    ][:5]

    top_paths = list(
        session.scalars(
            select(AttackPathModel)
            .where(AttackPathModel.scan_id == active_scan.id)
            .order_by(AttackPathModel.risk_score.desc(), AttackPathModel.hop_count.asc())
            .limit(5)
        ).all()
    )
    path_res_ids = {p.entry_resource_id for p in top_paths} | {
        p.target_resource_id for p in top_paths
    }
    path_resources: dict[uuid.UUID, ResourceModel] = {}
    if path_res_ids:
        rows = session.scalars(
            select(ResourceModel).where(ResourceModel.id.in_(path_res_ids))
        ).all()
        path_resources = {r.id: r for r in rows}

    posture_meta = active_scan.summary_metrics.get("posture", {})
    posture_grade = (
        str(posture_meta["grade"])
        if isinstance(posture_meta, dict) and posture_meta.get("grade")
        else None
    )
    posture_breakdown = (
        dict(posture_meta["breakdown"])
        if isinstance(posture_meta, dict) and isinstance(posture_meta.get("breakdown"), dict)
        else {}
    )

    return DashboardSummaryResponse(
        scan=ScanResponse.model_validate(active_scan),
        environment_name=env.name if env is not None else None,
        posture_score=float(active_scan.posture_score)
        if active_scan.posture_score is not None
        else None,
        posture_grade=posture_grade,
        posture_breakdown=posture_breakdown,
        total_resources=active_scan.total_resources,
        public_resource_count=int(active_scan.summary_metrics.get("public_resource_count", 0)),
        resources_by_type=dict(active_scan.summary_metrics.get("resources_by_type", {})),
        findings_by_severity={
            "critical": active_scan.critical_count,
            "high": active_scan.high_count,
            "medium": active_scan.medium_count,
            "low": active_scan.low_count,
            "informational": active_scan.info_count,
        },
        confirmed_finding_count=conf_map.get(Confidence.CONFIRMED.value, 0),
        potential_finding_count=conf_map.get(Confidence.POTENTIAL.value, 0),
        top_vulnerable_resources=top_vulnerable,
        critical_attack_paths=[_to_path_summary(p, path_resources) for p in top_paths],
        recent_scans=[ScanResponse.model_validate(s) for s in recent_scans],
    )


def build_posture_trends(
    session: Session,
    *,
    environment_id: uuid.UUID | None = None,
    limit: int = 20,
) -> PostureTrendsResponse:
    stmt = select(ScanModel).where(
        ScanModel.status.in_([ScanStatus.COMPLETED.value, ScanStatus.COMPLETED_WITH_WARNINGS.value])
    )
    if environment_id is not None:
        stmt = stmt.where(ScanModel.environment_id == environment_id)

    rows = list(session.scalars(stmt.order_by(ScanModel.started_at.desc()).limit(limit)).all())
    rows.reverse()  # Chronological order for trend charts

    points = [
        TrendPointResponse(
            scan_id=s.id,
            environment_id=s.environment_id,
            started_at=s.started_at,
            posture_score=float(s.posture_score) if s.posture_score is not None else None,
            total_resources=s.total_resources,
            critical_count=s.critical_count,
            high_count=s.high_count,
            medium_count=s.medium_count,
            low_count=s.low_count,
            attack_path_count=s.attack_path_count,
        )
        for s in rows
    ]
    return PostureTrendsResponse(environment_id=environment_id, points=points)


def compare_scans(
    session: Session,
    *,
    baseline: ScanModel,
    target: ScanModel,
) -> ScanComparisonResponse:
    base_findings = list(
        session.scalars(
            select(FindingModel)
            .options(joinedload(FindingModel.resource))
            .where(FindingModel.scan_id == baseline.id)
        ).all()
    )
    targ_findings = list(
        session.scalars(
            select(FindingModel)
            .options(joinedload(FindingModel.resource))
            .where(FindingModel.scan_id == target.id)
        ).all()
    )

    base_f_map = {(f.rule_id, f.resource.resource_uid): f for f in base_findings}
    targ_f_map = {(f.rule_id, f.resource.resource_uid): f for f in targ_findings}

    def _to_f_delta(f: FindingModel) -> FindingDeltaItem:
        return FindingDeltaItem(
            rule_id=f.rule_id,
            title=f.title,
            severity=Severity(f.severity),
            confidence=Confidence(f.confidence),
            resource_uid=f.resource.resource_uid,
            resource_name=f.resource.name,
        )

    new_findings = [_to_f_delta(f) for k, f in targ_f_map.items() if k not in base_f_map]
    resolved_findings = [_to_f_delta(f) for k, f in base_f_map.items() if k not in targ_f_map]

    base_paths = list(
        session.scalars(select(AttackPathModel).where(AttackPathModel.scan_id == baseline.id)).all()
    )
    targ_paths = list(
        session.scalars(select(AttackPathModel).where(AttackPathModel.scan_id == target.id)).all()
    )
    base_p_map = {p.path_hash: p for p in base_paths}
    targ_p_map = {p.path_hash: p for p in targ_paths}

    def _to_p_delta(p: AttackPathModel) -> AttackPathDeltaItem:
        return AttackPathDeltaItem(
            path_hash=p.path_hash,
            title=p.title,
            severity=Severity(p.severity),
            risk_score=float(p.risk_score),
            hop_count=p.hop_count,
        )

    new_paths = [_to_p_delta(p) for h, p in targ_p_map.items() if h not in base_p_map]
    eliminated_paths = [_to_p_delta(p) for h, p in base_p_map.items() if h not in targ_p_map]

    score_delta: float | None = None
    if baseline.posture_score is not None and target.posture_score is not None:
        score_delta = round(float(target.posture_score) - float(baseline.posture_score), 2)

    return ScanComparisonResponse(
        baseline_scan=ScanResponse.model_validate(baseline),
        target_scan=ScanResponse.model_validate(target),
        posture_score_delta=score_delta,
        attack_path_delta=target.attack_path_count - baseline.attack_path_count,
        severity_deltas={
            "critical": target.critical_count - baseline.critical_count,
            "high": target.high_count - baseline.high_count,
            "medium": target.medium_count - baseline.medium_count,
            "low": target.low_count - baseline.low_count,
            "informational": target.info_count - baseline.info_count,
        },
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        new_attack_paths=new_paths,
        eliminated_attack_paths=eliminated_paths,
    )
