"""NetworkX attack-path graph builder and bounded path discovery engine."""

import hashlib
from typing import Any

import networkx as nx

from cloudsentinel.detection.context import AnalysisContext
from cloudsentinel.detection.iam_analyzer import (
    detect_privilege_escalation,
    find_full_wildcard_statements,
)
from cloudsentinel.domain import (
    AttackPathResult,
    AttackPathStep,
    ConditionStatus,
    Confidence,
    DiscoveredResource,
    DiscoverySnapshot,
    FindingDraft,
    GraphAnalysisResult,
    ResourceEdge,
    ResourceType,
    Sensitivity,
    Severity,
)
from cloudsentinel.graph.transitions import (
    INTERNET_NODE_UID,
    ExploitableTransition,
    build_exploitable_transitions,
)


def _is_virtual_origin(uid: str) -> bool:
    return uid == INTERNET_NODE_UID or uid.startswith("external:account:")


def _hash_path(steps: list[AttackPathStep]) -> str:
    canonical = "|".join(f"{s.source_uid}>{s.edge_type.value}>{s.target_uid}" for s in steps)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _is_high_value_target(ctx: AnalysisContext, resource: DiscoveredResource) -> bool:
    if resource.resource_type in {ResourceType.S3_BUCKET, ResourceType.RDS_INSTANCE}:
        return resource.sensitivity in {Sensitivity.HIGH, Sensitivity.CRITICAL}

    if (
        resource.resource_type == ResourceType.IAM_ROLE
        and resource.sensitivity == Sensitivity.CRITICAL
    ):
        docs = ctx.attached_policies_for_principal(resource)
        if any(find_full_wildcard_statements(doc) for _pid, doc in docs):
            return True
        if detect_privilege_escalation(docs):
            return True
    return False


def _determine_path_severity(
    *,
    target: DiscoveredResource,
    origin_uid: str,
    steps: list[AttackPathStep],
    all_confirmed: bool,
) -> Severity:
    has_privesc_or_admin = any(
        s.edge_type.value == "CAN_ESCALATE_TO"
        or s.condition.mechanism == "iam_policy_mutation_privesc"
        for s in steps
    )
    is_internet = origin_uid == INTERNET_NODE_UID

    if target.sensitivity == Sensitivity.CRITICAL:
        if all_confirmed and (is_internet or has_privesc_or_admin or len(steps) <= 3):
            return Severity.CRITICAL
        return Severity.HIGH

    if target.sensitivity == Sensitivity.HIGH:
        if all_confirmed and is_internet and len(steps) == 1:
            return Severity.CRITICAL
        return Severity.HIGH if all_confirmed else Severity.MEDIUM

    return Severity.MEDIUM if all_confirmed else Severity.LOW


def _build_path_title(
    entry: DiscoveredResource,
    target: DiscoveredResource,
    origin_uid: str,
    steps: list[AttackPathStep],
) -> str:
    origin_label = "Internet" if origin_uid == INTERNET_NODE_UID else "External Account"
    if entry.resource_uid == target.resource_uid:
        return f"Direct {origin_label} Exposure of {target.resource_type.value.upper()} '{target.name}'"

    via_names = [s.edge_type.value.replace("_", " ").lower() for s in steps[1:]]
    via_clause = f" via {via_names[0]}" if via_names else ""
    return f"{origin_label} -> {entry.name} -> {target.name}{via_clause}"


class AttackPathGraphEngine:
    """Models AWS topology and exploitable transitions in NetworkX to identify attack paths."""

    def __init__(self, *, max_hops: int = 8, max_paths: int = 50) -> None:
        self._max_hops = max_hops
        self._max_paths = max_paths

    def analyze(
        self,
        snapshot: DiscoverySnapshot,
        findings: list[FindingDraft],
    ) -> GraphAnalysisResult:
        ctx = AnalysisContext(snapshot)
        transitions = build_exploitable_transitions(ctx)

        # Build an exploitable-only MultiDiGraph so structural topology edges are never traversed as exploits.
        exp_graph: nx.MultiDiGraph[Any] = nx.MultiDiGraph()
        for res in snapshot.resources:
            exp_graph.add_node(res.resource_uid)

        transition_lookup: dict[tuple[str, str, int], ExploitableTransition] = {}
        origin_uids: set[str] = set()

        for tr in transitions:
            exp_graph.add_node(tr.source_uid)
            exp_graph.add_node(tr.target_uid)
            edge_key = exp_graph.add_edge(
                tr.source_uid,
                tr.target_uid,
                edge_type=tr.edge_type.value,
                condition_status=tr.condition.status.value,
            )
            transition_lookup[(tr.source_uid, tr.target_uid, edge_key)] = tr
            if _is_virtual_origin(tr.source_uid):
                origin_uids.add(tr.source_uid)

        high_value_targets = [r for r in snapshot.resources if _is_high_value_target(ctx, r)]
        target_uid_set = {r.resource_uid for r in high_value_targets}

        findings_by_resource: dict[str, list[FindingDraft]] = {}
        for f in findings:
            findings_by_resource.setdefault(f.resource_uid, []).append(f)

        discovered_paths: dict[str, AttackPathResult] = {}

        for origin in sorted(origin_uids):
            for target in high_value_targets:
                if origin == target.resource_uid:
                    continue
                if not nx.has_path(exp_graph, origin, target.resource_uid):
                    continue

                raw_edge_paths = nx.all_simple_edge_paths(
                    exp_graph,
                    source=origin,
                    target=target.resource_uid,
                    cutoff=self._max_hops,
                )
                for edge_path in raw_edge_paths:
                    if not edge_path:
                        continue
                    steps: list[AttackPathStep] = []
                    referenced_uids: set[str] = set()
                    node_uids_on_path: list[str] = []

                    for idx, (u, v, k) in enumerate(edge_path, start=1):
                        tr = transition_lookup[(u, v, k)]
                        steps.append(
                            AttackPathStep(
                                order=idx,
                                source_uid=tr.source_uid,
                                target_uid=tr.target_uid,
                                edge_type=tr.edge_type,
                                condition=tr.condition,
                                explanation=tr.explanation,
                            )
                        )
                        referenced_uids.add(tr.target_uid)
                        referenced_uids.update(tr.referenced_resource_uids)
                        if not _is_virtual_origin(tr.target_uid):
                            node_uids_on_path.append(tr.target_uid)

                    if not node_uids_on_path:
                        continue

                    entry_uid = node_uids_on_path[0]
                    entry_res = ctx.get_resource(entry_uid)
                    if entry_res is None:
                        continue

                    # Skip paths whose target is an IAM role when a longer path from that role already reaches data,
                    # except when the role itself is the final reachable sensitive asset.
                    if (
                        target.resource_type == ResourceType.IAM_ROLE
                        and entry_uid == target.resource_uid
                    ):
                        has_downstream_data = any(
                            v in target_uid_set and v != target.resource_uid
                            for _, v in exp_graph.out_edges(target.resource_uid)
                        )
                        if has_downstream_data:
                            continue

                    all_confirmed = all(
                        s.condition.status == ConditionStatus.CONFIRMED for s in steps
                    )
                    confidence = Confidence.CONFIRMED if all_confirmed else Confidence.POTENTIAL
                    severity = _determine_path_severity(
                        target=target,
                        origin_uid=origin,
                        steps=steps,
                        all_confirmed=all_confirmed,
                    )

                    related_rules = sorted(
                        {
                            f.rule_id
                            for uid in referenced_uids
                            for f in findings_by_resource.get(uid, [])
                        }
                    )
                    path_hash = _hash_path(steps)
                    if path_hash in discovered_paths:
                        continue

                    intermediate_uids = (
                        node_uids_on_path[1:-1] if len(node_uids_on_path) > 2 else []
                    )
                    title = _build_path_title(entry_res, target, origin, steps)
                    summary = " -> ".join(s.explanation for s in steps)

                    discovered_paths[path_hash] = AttackPathResult(
                        path_hash=path_hash,
                        title=title,
                        severity=severity,
                        confidence=confidence,
                        entry_uid=entry_uid,
                        target_uid=target.resource_uid,
                        intermediate_uids=intermediate_uids,
                        steps=steps,
                        related_rule_ids=related_rules,
                        summary=summary,
                    )

        # Prune dominated detours: for the same (origin, entry, target), keep the highest-confidence
        # shortest path instead of noisy multi-hop detours through lower-privilege roles.
        best_by_pair: dict[tuple[str, str, str], AttackPathResult] = {}
        for candidate in discovered_paths.values():
            pair_key = (candidate.steps[0].source_uid, candidate.entry_uid, candidate.target_uid)
            existing = best_by_pair.get(pair_key)
            if existing is None:
                best_by_pair[pair_key] = candidate
                continue
            cand_rank = (
                0 if candidate.confidence == Confidence.CONFIRMED else 1,
                candidate.hop_count,
                -candidate.severity.rank,
            )
            exist_rank = (
                0 if existing.confidence == Confidence.CONFIRMED else 1,
                existing.hop_count,
                -existing.severity.rank,
            )
            if cand_rank < exist_rank:
                best_by_pair[pair_key] = candidate

        ranked_paths = sorted(
            best_by_pair.values(),
            key=lambda p: (
                -p.severity.rank,
                0 if p.confidence == Confidence.CONFIRMED else 1,
                p.hop_count,
                p.title,
            ),
        )[: self._max_paths]

        # Compute blast radius and path membership for downstream scoring.
        blast_radius: dict[str, int] = {}
        for res in snapshot.resources:
            descendants = nx.descendants(exp_graph, res.resource_uid)
            reachable_targets = descendants.intersection(target_uid_set) - {res.resource_uid}
            if reachable_targets:
                blast_radius[res.resource_uid] = len(reachable_targets)

        path_membership: dict[str, ConditionStatus] = {}
        for path in ranked_paths:
            status = (
                ConditionStatus.CONFIRMED
                if path.confidence == Confidence.CONFIRMED
                else ConditionStatus.CONDITIONAL
            )
            members = {path.entry_uid, path.target_uid, *path.intermediate_uids}
            for uid in members:
                prev = path_membership.get(uid)
                if prev != ConditionStatus.CONFIRMED:
                    path_membership[uid] = status

        # Combine structural snapshot relationships with internal exploitable edges.
        combined_edges: list[ResourceEdge] = list(snapshot.relationships)
        for tr in transitions:
            if _is_virtual_origin(tr.source_uid):
                continue
            combined_edges.append(
                ResourceEdge(
                    source_uid=tr.source_uid,
                    target_uid=tr.target_uid,
                    edge_type=tr.edge_type,
                    is_exploitable=True,
                    condition_status=tr.condition.status,
                    metadata={
                        "mechanism": tr.condition.mechanism,
                        "explanation": tr.explanation,
                        "explicit_deny_checked": tr.condition.explicit_deny_checked,
                        "caveats": list(tr.condition.caveats),
                        "evidence": dict(tr.condition.evidence),
                    },
                )
            )

        return GraphAnalysisResult(
            edges=combined_edges,
            attack_paths=ranked_paths,
            blast_radius_by_uid=blast_radius,
            path_membership_by_uid=path_membership,
        )
