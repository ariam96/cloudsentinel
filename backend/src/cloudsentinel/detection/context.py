from collections import defaultdict
from typing import Any

from cloudsentinel.domain import (
    DiscoveredResource,
    DiscoverySnapshot,
    EdgeType,
    ResourceEdge,
    ResourceType,
)


class AnalysisContext:
    """Indexed read-only view over a DiscoverySnapshot for fast rule and graph lookups."""

    def __init__(self, snapshot: DiscoverySnapshot) -> None:
        self._snapshot = snapshot
        self._by_uid: dict[str, DiscoveredResource] = {
            r.resource_uid: r for r in snapshot.resources
        }
        self._by_type: dict[ResourceType, list[DiscoveredResource]] = defaultdict(list)
        for res in snapshot.resources:
            self._by_type[res.resource_type].append(res)

        self._outgoing: dict[str, list[ResourceEdge]] = defaultdict(list)
        self._incoming: dict[str, list[ResourceEdge]] = defaultdict(list)
        for edge in snapshot.relationships:
            self._outgoing[edge.source_uid].append(edge)
            self._incoming[edge.target_uid].append(edge)

        self._subnet_to_rtb: dict[str, DiscoveredResource] = {}
        self._vpc_main_rtb: dict[str, DiscoveredResource] = {}
        self._attached_igws_by_vpc: dict[str, set[str]] = defaultdict(set)
        self._index_network_topology()

    def _index_network_topology(self) -> None:
        for igw in self._by_type.get(ResourceType.INTERNET_GATEWAY, []):
            for vpc_id in igw.attributes.get("attached_vpc_ids", []):
                if isinstance(vpc_id, str):
                    self._attached_igws_by_vpc[vpc_id].add(igw.resource_uid)

        for rtb in self._by_type.get(ResourceType.ROUTE_TABLE, []):
            vpc_id = rtb.attributes.get("vpc_id")
            if isinstance(vpc_id, str) and rtb.attributes.get("is_main") is True:
                self._vpc_main_rtb[vpc_id] = rtb
            for subnet_id in rtb.attributes.get("associated_subnet_ids", []):
                if isinstance(subnet_id, str):
                    self._subnet_to_rtb[subnet_id] = rtb

    @property
    def snapshot(self) -> DiscoverySnapshot:
        return self._snapshot

    def get_resource(self, resource_uid: str) -> DiscoveredResource | None:
        return self._by_uid.get(resource_uid)

    def by_type(self, resource_type: ResourceType) -> list[DiscoveredResource]:
        return list(self._by_type.get(resource_type, []))

    def outgoing_edges(self, resource_uid: str) -> list[ResourceEdge]:
        return list(self._outgoing.get(resource_uid, []))

    def incoming_edges(self, resource_uid: str) -> list[ResourceEdge]:
        return list(self._incoming.get(resource_uid, []))

    def subnet_route_table(self, subnet_uid: str) -> DiscoveredResource | None:
        if subnet_uid in self._subnet_to_rtb:
            return self._subnet_to_rtb[subnet_uid]
        subnet = self._by_uid.get(subnet_uid)
        if subnet is None:
            return None
        vpc_id = subnet.attributes.get("vpc_id")
        if isinstance(vpc_id, str):
            return self._vpc_main_rtb.get(vpc_id)
        return None

    def attached_igws_for_vpc(self, vpc_id: str) -> set[str]:
        return set(self._attached_igws_by_vpc.get(vpc_id, set()))

    def security_groups_for_resource(
        self, resource: DiscoveredResource
    ) -> list[DiscoveredResource]:
        sg_ids: set[str] = set()
        raw_ids = resource.attributes.get("security_group_ids", [])
        if isinstance(raw_ids, list):
            sg_ids.update(s for s in raw_ids if isinstance(s, str))
        for edge in self._outgoing.get(resource.resource_uid, []):
            if edge.edge_type == EdgeType.MEMBER_OF_SG:
                sg_ids.add(edge.target_uid)
        return [
            self._by_uid[sg_id]
            for sg_id in sorted(sg_ids)
            if sg_id in self._by_uid
            and self._by_uid[sg_id].resource_type == ResourceType.SECURITY_GROUP
        ]

    def attached_policies_for_principal(
        self, principal: DiscoveredResource
    ) -> list[tuple[str, dict[str, Any]]]:
        """Return (policy_id_or_name, document) pairs for attached managed and inline policies."""
        docs: list[tuple[str, dict[str, Any]]] = []
        seen_arns: set[str] = set()

        for arn in principal.attributes.get("attached_policy_arns", []):
            if isinstance(arn, str) and arn not in seen_arns:
                seen_arns.add(arn)
                pol = self._by_uid.get(arn)
                if pol is not None:
                    doc = pol.attributes.get("document")
                    if isinstance(doc, dict):
                        docs.append((pol.resource_uid, doc))

        for inline in principal.attributes.get("inline_policies", []):
            if isinstance(inline, dict) and isinstance(inline.get("document"), dict):
                name = str(inline.get("name", "inline"))
                docs.append((f"{principal.resource_uid}#inline:{name}", inline["document"]))

        return docs
