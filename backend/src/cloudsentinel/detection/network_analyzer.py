"""CIDR, route-table, and 3-factor internet exposure analyzer for AWS networking."""

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from cloudsentinel.domain import AnalysisContextView, DiscoveredResource

MANAGEMENT_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
}

DATABASE_PORTS: dict[int, str] = {
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


@dataclass(frozen=True)
class ExposedIngressRule:
    security_group_uid: str
    security_group_name: str
    protocol: str
    from_port: int | None
    to_port: int | None
    public_cidrs: tuple[str, ...]
    matched_sensitive_ports: tuple[tuple[int, str], ...] = ()


@dataclass(frozen=True)
class InternetExposureResult:
    is_internet_exposed: bool
    has_public_ip_or_flag: bool
    has_igw_route: bool
    has_public_sg_ingress: bool
    route_table_uid: str | None = None
    internet_gateway_uid: str | None = None
    exposed_rules: list[ExposedIngressRule] = field(default_factory=list)
    exposed_ports: list[int] = field(default_factory=list)


def is_unrestricted_cidr(cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return False
    return net.prefixlen == 0


def is_public_cidr(cidr: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return False
    if net.prefixlen == 0:
        return True
    return bool(net.is_global)


def rule_exposes_port(
    *,
    protocol: str,
    from_port: int | None,
    to_port: int | None,
    target_port: int,
) -> bool:
    proto = protocol.lower()
    if proto in {"-1", "all"}:
        return True
    if proto not in {"tcp", "udp"}:
        return False
    if from_port is None or to_port is None:
        return True
    return from_port <= target_port <= to_port


def extract_public_ingress_rules(
    sg: DiscoveredResource,
    *,
    unrestricted_only: bool = False,
) -> list[ExposedIngressRule]:
    """Return SG ingress rules permitting public (or strictly 0.0.0.0/0, ::/0) traffic."""
    results: list[ExposedIngressRule] = []
    checker = is_unrestricted_cidr if unrestricted_only else is_public_cidr

    for raw_rule in sg.attributes.get("ingress_rules", []):
        if not isinstance(raw_rule, dict):
            continue
        all_cidrs = [
            str(c)
            for c in [*raw_rule.get("cidrs", []), *raw_rule.get("ipv6_cidrs", [])]
            if isinstance(c, str)
        ]
        matched_cidrs = tuple(c for c in all_cidrs if checker(c))
        if not matched_cidrs:
            continue

        protocol = str(raw_rule.get("protocol", "-1"))
        from_port = raw_rule.get("from_port")
        to_port = raw_rule.get("to_port")
        f_port = int(from_port) if isinstance(from_port, int) else None
        t_port = int(to_port) if isinstance(to_port, int) else None

        sensitive: list[tuple[int, str]] = []
        for port, label in (*MANAGEMENT_PORTS.items(), *DATABASE_PORTS.items()):
            if rule_exposes_port(
                protocol=protocol, from_port=f_port, to_port=t_port, target_port=port
            ):
                sensitive.append((port, label))

        results.append(
            ExposedIngressRule(
                security_group_uid=sg.resource_uid,
                security_group_name=sg.name,
                protocol=protocol,
                from_port=f_port,
                to_port=t_port,
                public_cidrs=matched_cidrs,
                matched_sensitive_ports=tuple(sensitive),
            )
        )
    return results


def subnet_igw_route(
    ctx: AnalysisContextView,
    subnet_uid: str,
) -> tuple[str | None, str | None]:
    """Return (route_table_uid, igw_uid) if the subnet routes 0.0.0.0/0 or ::/0 to an attached IGW."""
    subnet = ctx.get_resource(subnet_uid)
    if subnet is None:
        return None, None
    vpc_id = subnet.attributes.get("vpc_id")
    if not isinstance(vpc_id, str):
        return None, None

    rtb = ctx.subnet_route_table(subnet_uid)
    if rtb is None:
        return None, None

    attached_igws = ctx.attached_igws_for_vpc(vpc_id)
    for route in rtb.attributes.get("routes", []):
        if not isinstance(route, dict):
            continue
        if str(route.get("state", "active")).lower() != "active":
            continue
        dest = str(route.get("destination_cidr", ""))
        target = str(route.get("target", ""))
        if is_unrestricted_cidr(dest) and target in attached_igws:
            return rtb.resource_uid, target

    return rtb.resource_uid, None


def evaluate_ec2_internet_exposure(
    ctx: AnalysisContextView,
    ec2: DiscoveredResource,
) -> InternetExposureResult:
    """Confirm EC2 internet exposure only when public IP, IGW route, and public SG ingress all hold."""
    public_ip = ec2.attributes.get("public_ip")
    has_public_ip = isinstance(public_ip, str) and bool(public_ip.strip())

    subnet_id = ec2.attributes.get("subnet_id")
    rtb_uid: str | None = None
    igw_uid: str | None = None
    if isinstance(subnet_id, str):
        rtb_uid, igw_uid = subnet_igw_route(ctx, subnet_id)
    has_igw_route = igw_uid is not None

    exposed_rules: list[ExposedIngressRule] = []
    exposed_ports: set[int] = set()
    for sg in ctx.security_groups_for_resource(ec2):
        for rule in extract_public_ingress_rules(sg):
            exposed_rules.append(rule)
            if rule.from_port is not None and rule.from_port == rule.to_port:
                exposed_ports.add(rule.from_port)
            elif rule.matched_sensitive_ports:
                exposed_ports.update(p for p, _ in rule.matched_sensitive_ports)

    has_public_sg = bool(exposed_rules)
    confirmed_exposed = has_public_ip and has_igw_route and has_public_sg

    return InternetExposureResult(
        is_internet_exposed=confirmed_exposed,
        has_public_ip_or_flag=has_public_ip,
        has_igw_route=has_igw_route,
        has_public_sg_ingress=has_public_sg,
        route_table_uid=rtb_uid,
        internet_gateway_uid=igw_uid,
        exposed_rules=exposed_rules,
        exposed_ports=sorted(exposed_ports),
    )


def evaluate_rds_internet_exposure(
    ctx: AnalysisContextView,
    rds: DiscoveredResource,
) -> InternetExposureResult:
    """Evaluate RDS internet reachability across publicly_accessible, subnet IGW route, and SG port."""
    publicly_accessible = rds.attributes.get("publicly_accessible") is True
    db_port = rds.attributes.get("port")
    target_port = int(db_port) if isinstance(db_port, int) else 5432

    rtb_uid: str | None = None
    igw_uid: str | None = None
    for subnet_id in rds.attributes.get("subnet_ids", []):
        if isinstance(subnet_id, str):
            cand_rtb, cand_igw = subnet_igw_route(ctx, subnet_id)
            if cand_igw is not None:
                rtb_uid, igw_uid = cand_rtb, cand_igw
                break
    has_igw_route = igw_uid is not None

    exposed_rules: list[ExposedIngressRule] = []
    for sg in ctx.security_groups_for_resource(rds):
        for rule in extract_public_ingress_rules(sg):
            if rule_exposes_port(
                protocol=rule.protocol,
                from_port=rule.from_port,
                to_port=rule.to_port,
                target_port=target_port,
            ):
                exposed_rules.append(rule)

    has_public_sg = bool(exposed_rules)
    confirmed_exposed = publicly_accessible and has_igw_route and has_public_sg
    return InternetExposureResult(
        is_internet_exposed=confirmed_exposed,
        has_public_ip_or_flag=publicly_accessible,
        has_igw_route=has_igw_route,
        has_public_sg_ingress=has_public_sg,
        route_table_uid=rtb_uid,
        internet_gateway_uid=igw_uid,
        exposed_rules=exposed_rules,
        exposed_ports=[target_port] if has_public_sg else [],
    )


def serialize_ingress_rule(rule: ExposedIngressRule) -> dict[str, Any]:
    return {
        "security_group_uid": rule.security_group_uid,
        "security_group_name": rule.security_group_name,
        "protocol": rule.protocol,
        "from_port": rule.from_port,
        "to_port": rule.to_port,
        "public_cidrs": list(rule.public_cidrs),
        "matched_sensitive_ports": [
            {"port": p, "service": name} for p, name in rule.matched_sensitive_ports
        ],
    }
