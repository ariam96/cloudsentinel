"""Deterministic, explainable risk scoring for resources, attack paths, and overall posture."""

from cloudsentinel.detection.context import AnalysisContext
from cloudsentinel.detection.iam_analyzer import (
    detect_privilege_escalation,
    find_broad_service_wildcard_statements,
    find_full_wildcard_statements,
)
from cloudsentinel.detection.network_analyzer import (
    evaluate_ec2_internet_exposure,
    evaluate_rds_internet_exposure,
)
from cloudsentinel.domain import (
    AttackPathResult,
    ConditionStatus,
    Confidence,
    DiscoveredResource,
    DiscoverySnapshot,
    FindingDraft,
    GraphAnalysisResult,
    PostureScore,
    ResourceType,
    ScoreBreakdown,
    ScoreComponent,
    Sensitivity,
    Severity,
)
from cloudsentinel.graph.transitions import INTERNET_NODE_UID

_SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 38.0,
    Severity.HIGH: 24.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
    Severity.INFORMATIONAL: 1.0,
}

_SENSITIVITY_MULTIPLIERS: dict[Sensitivity, float] = {
    Sensitivity.CRITICAL: 1.25,
    Sensitivity.HIGH: 1.12,
    Sensitivity.MEDIUM: 1.05,
    Sensitivity.LOW: 1.00,
}

_PATH_BASE_BY_SEVERITY: dict[Severity, float] = {
    Severity.CRITICAL: 55.0,
    Severity.HIGH: 42.0,
    Severity.MEDIUM: 28.0,
    Severity.LOW: 15.0,
    Severity.INFORMATIONAL: 5.0,
}


def _letter_grade(posture_score: float) -> str:
    if posture_score >= 90.0:
        return "A"
    if posture_score >= 80.0:
        return "B"
    if posture_score >= 65.0:
        return "C"
    if posture_score >= 50.0:
        return "D"
    return "F"


def _internet_exposure_multiplier(
    ctx: AnalysisContext,
    resource: DiscoveredResource,
) -> tuple[float, str]:
    if resource.resource_type == ResourceType.EC2_INSTANCE:
        exp = evaluate_ec2_internet_exposure(ctx, resource)
        if exp.is_internet_exposed:
            return 1.30, "Confirmed internet-exposed EC2 (public IP + IGW route + public SG)"
        if exp.has_igw_route:
            return 1.10, "Instance in public-routed subnet with restricted ingress"
        return 1.00, "Private instance"

    if resource.resource_type == ResourceType.RDS_INSTANCE:
        exp = evaluate_rds_internet_exposure(ctx, resource)
        if exp.is_internet_exposed:
            return 1.30, "Confirmed internet-reachable RDS endpoint"
        if resource.attributes.get("publicly_accessible") is True:
            return 1.15, "RDS marked PubliclyAccessible"
        return 1.00, "Private database"

    if resource.is_public:
        return 1.25, "Publicly exposed resource"
    return 1.00, "Internal / private resource"


def _privilege_multiplier(
    ctx: AnalysisContext,
    resource: DiscoveredResource,
) -> tuple[float, str]:
    policy_docs: list[tuple[str, dict[str, object]]] = []
    if resource.resource_type == ResourceType.IAM_POLICY:
        doc = resource.attributes.get("document")
        if isinstance(doc, dict):
            policy_docs = [(resource.resource_uid, doc)]
    elif resource.resource_type in {ResourceType.IAM_ROLE, ResourceType.IAM_USER}:
        policy_docs = ctx.attached_policies_for_principal(resource)
    elif resource.resource_type == ResourceType.EC2_INSTANCE:
        role_arn = resource.attributes.get("iam_instance_profile_role_arn")
        role = ctx.get_resource(str(role_arn)) if isinstance(role_arn, str) else None
        if role is not None:
            policy_docs = ctx.attached_policies_for_principal(role)
    elif resource.resource_type == ResourceType.LAMBDA_FUNCTION:
        role_arn = resource.attributes.get("role_arn")
        role = ctx.get_resource(str(role_arn)) if isinstance(role_arn, str) else None
        if role is not None:
            policy_docs = ctx.attached_policies_for_principal(role)

    if not policy_docs:
        return 1.00, "Standard / no attached IAM privileges"

    if any(
        find_full_wildcard_statements(doc) for _pid, doc in policy_docs
    ) or detect_privilege_escalation(policy_docs):
        return 1.25, "Admin wildcard or privilege-escalation IAM capabilities"

    if any(find_broad_service_wildcard_statements(doc) for _pid, doc in policy_docs):
        return 1.12, "Broad high-impact service wildcard permissions"

    return 1.00, "Least-privilege or scoped IAM permissions"


class DefaultRiskScoringEngine:
    """Transparent formula-based risk scorer (formula_version = 1.0)."""

    formula_version: str = "1.0"

    def score_resources(
        self,
        snapshot: DiscoverySnapshot,
        findings: list[FindingDraft],
        graph_result: GraphAnalysisResult,
    ) -> dict[str, ScoreBreakdown]:
        ctx = AnalysisContext(snapshot)
        findings_by_uid: dict[str, list[FindingDraft]] = {}
        for f in findings:
            findings_by_uid.setdefault(f.resource_uid, []).append(f)

        scores: dict[str, ScoreBreakdown] = {}
        for res in snapshot.resources:
            res_findings = findings_by_uid.get(res.resource_uid, [])
            weighted = sorted(
                (
                    _SEVERITY_WEIGHTS[f.severity]
                    * (1.0 if f.confidence == Confidence.CONFIRMED else 0.65)
                    for f in res_findings
                ),
                reverse=True,
            )
            finding_base = min(55.0, sum(w * (0.75**idx) for idx, w in enumerate(weighted)))

            net_mult, net_detail = _internet_exposure_multiplier(ctx, res)
            priv_mult, priv_detail = _privilege_multiplier(ctx, res)
            sens_mult = _SENSITIVITY_MULTIPLIERS[res.sensitivity]

            path_status = graph_result.path_membership_by_uid.get(res.resource_uid)
            if path_status == ConditionStatus.CONFIRMED:
                path_bonus = 12.0
                path_detail = "Participates in a confirmed exploitable attack path"
            elif path_status == ConditionStatus.CONDITIONAL:
                path_bonus = 6.0
                path_detail = "Participates in a conditional attack path"
            else:
                path_bonus = 0.0
                path_detail = "Not on any detected attack path"

            blast_targets = graph_result.blast_radius_by_uid.get(res.resource_uid, 0)
            blast_bonus = min(12.0, 4.0 * blast_targets)

            # If a resource is a sensitive pivot/target on a path with 0 direct findings (e.g. IAM role
            # whose policy is scored separately), give a small contextual base from path + sensitivity.
            effective_base = finding_base
            if effective_base == 0.0 and path_bonus > 0.0:
                effective_base = 10.0 * sens_mult

            raw_score = effective_base * net_mult * priv_mult * sens_mult + path_bonus + blast_bonus
            final_score = round(min(100.0, max(0.0, raw_score)), 2)

            components = [
                ScoreComponent(
                    factor="finding_severity_base",
                    value=round(effective_base, 2),
                    detail=f"{len(res_findings)} finding(s) with diminishing-returns cap (55 max)",
                ),
                ScoreComponent(factor="internet_exposure", value=net_mult, detail=net_detail),
                ScoreComponent(factor="privilege_level", value=priv_mult, detail=priv_detail),
                ScoreComponent(
                    factor="asset_sensitivity",
                    value=sens_mult,
                    detail=f"Asset sensitivity tier: {res.sensitivity.value}",
                ),
                ScoreComponent(
                    factor="attack_path_reachability", value=path_bonus, detail=path_detail
                ),
                ScoreComponent(
                    factor="blast_radius_bonus",
                    value=round(blast_bonus, 2),
                    detail=f"{blast_targets} downstream sensitive target(s) reachable",
                ),
            ]
            scores[res.resource_uid] = ScoreBreakdown(
                final_score=final_score,
                formula_version=self.formula_version,
                components=components,
            )

        return scores

    def score_attack_path(
        self,
        path: AttackPathResult,
        resource_scores: dict[str, ScoreBreakdown],
    ) -> ScoreBreakdown:
        base = _PATH_BASE_BY_SEVERITY[path.severity]
        conf_mult = 1.0 if path.confidence == Confidence.CONFIRMED else 0.80

        origin_uid = path.steps[0].source_uid
        is_internet = origin_uid == INTERNET_NODE_UID
        origin_mult = 1.20 if is_internet else 1.10
        origin_detail = (
            "Direct public internet entry" if is_internet else "Cross-account external entry"
        )

        brevity_mult = round(max(0.80, 1.05 - 0.05 * (path.hop_count - 1)), 2)

        target_risk = (
            resource_scores[path.target_uid].final_score
            if path.target_uid in resource_scores
            else 0.0
        )
        entry_risk = (
            resource_scores[path.entry_uid].final_score
            if path.entry_uid in resource_scores
            else 0.0
        )
        context_bonus = round(min(25.0, 0.25 * target_risk + 0.10 * entry_risk), 2)

        final_score = round(
            min(100.0, max(0.0, base * conf_mult * origin_mult * brevity_mult + context_bonus)),
            2,
        )

        return ScoreBreakdown(
            final_score=final_score,
            formula_version=self.formula_version,
            components=[
                ScoreComponent(
                    factor="path_severity_base",
                    value=base,
                    detail=f"Path severity: {path.severity.value}",
                ),
                ScoreComponent(
                    factor="confidence_multiplier",
                    value=conf_mult,
                    detail=f"Transition confidence: {path.confidence.value}",
                ),
                ScoreComponent(
                    factor="entry_exposure_multiplier",
                    value=origin_mult,
                    detail=origin_detail,
                ),
                ScoreComponent(
                    factor="path_brevity_multiplier",
                    value=brevity_mult,
                    detail=f"{path.hop_count} exploitable hop(s) (shorter paths score higher)",
                ),
                ScoreComponent(
                    factor="endpoint_risk_contribution",
                    value=context_bonus,
                    detail=f"Weighted contribution from entry ({entry_risk}) and target ({target_risk})",
                ),
            ],
        )

    def score_posture(
        self,
        resource_scores: dict[str, ScoreBreakdown],
        attack_paths: list[AttackPathResult],
        findings: list[FindingDraft],
    ) -> PostureScore:
        _ = resource_scores

        crit_path_pen = 0.0
        high_path_pen = 0.0
        for p in attack_paths:
            scale = 1.0 if p.confidence == Confidence.CONFIRMED else 0.5
            if p.severity == Severity.CRITICAL:
                crit_path_pen += 14.0 * scale
            elif p.severity == Severity.HIGH:
                high_path_pen += 8.0 * scale
            elif p.severity == Severity.MEDIUM:
                high_path_pen += 4.0 * scale
        crit_path_pen = min(42.0, crit_path_pen)
        high_path_pen = min(20.0, high_path_pen)

        sev_caps = {
            Severity.CRITICAL: (6.0, 24.0),
            Severity.HIGH: (3.5, 14.0),
            Severity.MEDIUM: (1.5, 7.5),
            Severity.LOW: (0.5, 2.5),
            Severity.INFORMATIONAL: (0.0, 0.0),
        }
        raw_finding_pen: dict[Severity, float] = dict.fromkeys(Severity, 0.0)
        for f in findings:
            per_item, _cap = sev_caps[f.severity]
            scale = 1.0 if f.confidence == Confidence.CONFIRMED else 0.6
            raw_finding_pen[f.severity] += per_item * scale

        finding_penalties = {
            sev: round(min(sev_caps[sev][1], val), 2) for sev, val in raw_finding_pen.items()
        }
        total_finding_pen = sum(finding_penalties.values())
        total_penalty = round(crit_path_pen + high_path_pen + total_finding_pen, 2)
        score = round(max(0.0, min(100.0, 100.0 - total_penalty)), 2)

        breakdown = ScoreBreakdown(
            final_score=score,
            formula_version=self.formula_version,
            components=[
                ScoreComponent(
                    factor="baseline_posture",
                    value=100.0,
                    detail="Healthy environment starting baseline",
                ),
                ScoreComponent(
                    factor="critical_attack_path_penalty",
                    value=-round(crit_path_pen, 2),
                    detail="Penalty for critical exploitable attack paths (cap -42)",
                ),
                ScoreComponent(
                    factor="high_attack_path_penalty",
                    value=-round(high_path_pen, 2),
                    detail="Penalty for high/medium attack paths (cap -20)",
                ),
                ScoreComponent(
                    factor="finding_severity_penalty",
                    value=-round(total_finding_pen, 2),
                    detail=(
                        f"Severity penalties: critical -{finding_penalties[Severity.CRITICAL]}, "
                        f"high -{finding_penalties[Severity.HIGH]}, "
                        f"medium -{finding_penalties[Severity.MEDIUM]}, "
                        f"low -{finding_penalties[Severity.LOW]}"
                    ),
                ),
            ],
        )
        return PostureScore(score=score, grade=_letter_grade(score), breakdown=breakdown)
