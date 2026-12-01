"""Scan orchestration service coordinating discovery, analysis, and persistence."""

import uuid
from datetime import UTC, datetime
from typing import Protocol

import structlog
from sqlalchemy.orm import Session

from cloudsentinel.db.models import (
    AttackPathModel,
    EnvironmentModel,
    FindingModel,
    ResourceModel,
    ResourceRelationshipModel,
    ScanModel,
)
from cloudsentinel.discovery.demo_provider import DemoResourceProvider
from cloudsentinel.domain import (
    DiscoverySnapshot,
    EnvironmentMode,
    FindingDraft,
    GraphAnalysisResult,
    GraphEngine,
    RemediationEngine,
    ResourceProvider,
    RiskScoringEngine,
    ScanStatus,
    Severity,
)
from cloudsentinel.services.audit_service import record_audit_event

logger = structlog.get_logger(__name__)


class DetectionRunner(Protocol):
    def run(self, snapshot: DiscoverySnapshot) -> list[FindingDraft]: ...


class UnsupportedEnvironmentModeError(ValueError):
    pass


class ScanService:
    def __init__(
        self,
        *,
        detection_runner: DetectionRunner | None = None,
        graph_engine: GraphEngine | None = None,
        scoring_engine: RiskScoringEngine | None = None,
        remediation_engine: RemediationEngine | None = None,
    ) -> None:
        self._detection_runner = detection_runner
        self._graph_engine = graph_engine
        self._scoring_engine = scoring_engine
        self._remediation_engine = remediation_engine

    def _build_provider(self, environment: EnvironmentModel) -> ResourceProvider:
        if environment.mode == EnvironmentMode.DEMO.value:
            scenario = environment.demo_scenario or "vulnerable_enterprise"
            return DemoResourceProvider(scenario=scenario)
        raise UnsupportedEnvironmentModeError("Live AWS discovery provider is not configured yet.")

    def run_scan(
        self,
        session: Session,
        *,
        environment: EnvironmentModel,
        triggered_by: uuid.UUID | None = None,
        ip_address: str | None = None,
    ) -> ScanModel:
        """Execute a full scan for an environment and persist all results atomically."""
        scan = ScanModel(
            environment_id=environment.id,
            status=ScanStatus.RUNNING.value,
            triggered_by=triggered_by,
            started_at=datetime.now(UTC),
            warnings=[],
            summary_metrics={},
        )
        session.add(scan)
        session.flush()

        record_audit_event(
            session,
            action="scan.trigger",
            user_id=triggered_by,
            target_type="scan",
            target_id=str(scan.id),
            ip_address=ip_address,
            metadata={"environment_id": str(environment.id), "mode": environment.mode},
        )
        session.commit()

        try:
            provider = self._build_provider(environment)
            snapshot = provider.discover(list(environment.regions))
            self._persist_snapshot_results(session, scan, snapshot)
            session.commit()
            session.refresh(scan)
            return scan
        except Exception as exc:
            session.rollback()
            failed_scan = session.get(ScanModel, scan.id)
            if failed_scan is not None:
                failed_scan.status = ScanStatus.FAILED.value
                failed_scan.completed_at = datetime.now(UTC)
                failed_scan.error_message = str(exc)[:1000]
                session.commit()
            logger.error("scan_execution_failed", scan_id=str(scan.id), exc_type=type(exc).__name__)
            raise

    def _persist_snapshot_results(
        self,
        session: Session,
        scan: ScanModel,
        snapshot: DiscoverySnapshot,
    ) -> None:
        findings: list[FindingDraft] = (
            self._detection_runner.run(snapshot) if self._detection_runner is not None else []
        )

        graph_result = (
            self._graph_engine.analyze(snapshot, findings)
            if self._graph_engine is not None
            else GraphAnalysisResult(edges=list(snapshot.relationships))
        )

        resource_scores = (
            self._scoring_engine.score_resources(snapshot, findings, graph_result)
            if self._scoring_engine is not None
            else {}
        )

        uid_to_model: dict[str, ResourceModel] = {}
        type_counts: dict[str, int] = {}
        public_count = 0

        for res in snapshot.resources:
            breakdown = resource_scores.get(res.resource_uid)
            row = ResourceModel(
                scan_id=scan.id,
                resource_uid=res.resource_uid,
                resource_type=res.resource_type.value,
                name=res.name,
                region=res.region,
                account_id=res.account_id,
                is_public=res.is_public,
                sensitivity=res.sensitivity.value,
                risk_score=breakdown.final_score if breakdown else 0.0,
                score_breakdown=breakdown.model_dump() if breakdown else {},
                attributes=dict(res.attributes),
                tags=dict(res.tags),
                discovered_at=res.discovered_at,
            )
            session.add(row)
            uid_to_model[res.resource_uid] = row
            type_counts[res.resource_type.value] = type_counts.get(res.resource_type.value, 0) + 1
            if res.is_public:
                public_count += 1

        session.flush()

        for edge in graph_result.edges:
            src_row = uid_to_model.get(edge.source_uid)
            dst_row = uid_to_model.get(edge.target_uid)
            if src_row is None or dst_row is None:
                continue
            session.add(
                ResourceRelationshipModel(
                    scan_id=scan.id,
                    source_resource_id=src_row.id,
                    target_resource_id=dst_row.id,
                    relationship_type=edge.edge_type.value,
                    is_exploitable=edge.is_exploitable,
                    condition_status=edge.condition_status.value,
                    edge_metadata=dict(edge.metadata),
                )
            )

        severity_counts: dict[Severity, int] = dict.fromkeys(Severity, 0)
        rule_to_finding_ids: dict[tuple[str, str], str] = {}
        resource_by_uid = {r.resource_uid: r for r in snapshot.resources}

        for finding in findings:
            res_row = uid_to_model.get(finding.resource_uid)
            if res_row is None:
                continue
            remediation_dict: dict[str, object] = {}
            if finding.remediation is not None:
                remediation_dict = finding.remediation.model_dump()
            elif self._remediation_engine is not None:
                domain_res = resource_by_uid[finding.resource_uid]
                advice = self._remediation_engine.build_advice(finding, domain_res)
                remediation_dict = advice.model_dump()

            f_row = FindingModel(
                scan_id=scan.id,
                resource_id=res_row.id,
                rule_id=finding.rule_id,
                rule_name=finding.rule_name,
                category=finding.category.value,
                severity=finding.severity.value,
                confidence=finding.confidence.value,
                status="open",
                title=finding.title,
                description=finding.description,
                impact=finding.impact,
                evidence=dict(finding.evidence),
                remediation=remediation_dict,
                references=[ref.model_dump() for ref in finding.references],
            )
            session.add(f_row)
            session.flush()
            severity_counts[finding.severity] += 1
            rule_to_finding_ids[(finding.rule_id, finding.resource_uid)] = str(f_row.id)

        for path in graph_result.attack_paths:
            entry_row = uid_to_model.get(path.entry_uid)
            target_row = uid_to_model.get(path.target_uid)
            if entry_row is None or target_row is None:
                continue
            path_breakdown = (
                self._scoring_engine.score_attack_path(path, resource_scores)
                if self._scoring_engine is not None
                else None
            )
            path_resource_uids = {path.entry_uid, path.target_uid, *path.intermediate_uids}
            for step in path.steps:
                ev = step.condition.evidence
                for pol in ev.get("matched_policies", []):
                    if isinstance(pol, str):
                        path_resource_uids.add(pol)
                for rule_ev in ev.get("exposed_rules", []):
                    if isinstance(rule_ev, dict) and isinstance(
                        rule_ev.get("security_group_uid"), str
                    ):
                        path_resource_uids.add(rule_ev["security_group_uid"])
                if isinstance(ev.get("target_sg_uid"), str):
                    path_resource_uids.add(ev["target_sg_uid"])

            related_ids = sorted(
                {
                    fid
                    for (rid, uid), fid in rule_to_finding_ids.items()
                    if rid in path.related_rule_ids and uid in path_resource_uids
                }
            )
            session.add(
                AttackPathModel(
                    scan_id=scan.id,
                    path_hash=path.path_hash,
                    title=path.title,
                    severity=path.severity.value,
                    confidence=path.confidence.value,
                    risk_score=path_breakdown.final_score if path_breakdown else 0.0,
                    score_breakdown=path_breakdown.model_dump() if path_breakdown else {},
                    entry_resource_id=entry_row.id,
                    target_resource_id=target_row.id,
                    hop_count=path.hop_count,
                    summary=path.summary,
                    steps=[step.model_dump() for step in path.steps],
                    finding_ids=related_ids,
                )
            )

        posture_score_val: float | None = None
        posture_summary: dict[str, object] = {}
        if self._scoring_engine is not None:
            posture = self._scoring_engine.score_posture(
                resource_scores, graph_result.attack_paths, findings
            )
            posture_score_val = posture.score
            posture_summary = posture.model_dump()

        scan.total_resources = len(snapshot.resources)
        scan.critical_count = severity_counts[Severity.CRITICAL]
        scan.high_count = severity_counts[Severity.HIGH]
        scan.medium_count = severity_counts[Severity.MEDIUM]
        scan.low_count = severity_counts[Severity.LOW]
        scan.info_count = severity_counts[Severity.INFORMATIONAL]
        scan.attack_path_count = len(graph_result.attack_paths)
        scan.posture_score = posture_score_val
        scan.warnings = [w.model_dump(mode="json") for w in snapshot.warnings]
        scan.summary_metrics = {
            "resources_by_type": type_counts,
            "public_resource_count": public_count,
            "regions": list(snapshot.regions),
            "posture": posture_summary,
        }
        scan.status = (
            ScanStatus.COMPLETED_WITH_WARNINGS.value
            if snapshot.warnings
            else ScanStatus.COMPLETED.value
        )
        scan.completed_at = datetime.now(UTC)
