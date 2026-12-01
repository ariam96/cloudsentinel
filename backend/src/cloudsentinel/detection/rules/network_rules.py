from cloudsentinel.detection.network_analyzer import (
    DATABASE_PORTS,
    MANAGEMENT_PORTS,
    evaluate_ec2_internet_exposure,
    extract_public_ingress_rules,
    serialize_ingress_rule,
)
from cloudsentinel.domain import (
    AnalysisContextView,
    ComplianceReference,
    Confidence,
    FindingCategory,
    ResourceType,
    RuleMatch,
    RuleMetadata,
    Severity,
)


class PublicEc2InstanceRule:
    metadata = RuleMetadata(
        rule_id="CS-NET-001",
        name="Publicly Exposed EC2 Instance",
        description="Confirms an EC2 instance is reachable from the internet via public IP, active IGW route, and public security group ingress.",
        severity=Severity.HIGH,
        category=FindingCategory.NETWORK,
        resource_types=(ResourceType.EC2_INSTANCE,),
        references=(
            ComplianceReference(
                framework="MITRE ATT&CK",
                identifier="T1190",
                title="Exploit Public-Facing Application",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for ec2 in ctx.by_type(ResourceType.EC2_INSTANCE):
            exposure = evaluate_ec2_internet_exposure(ctx, ec2)
            if not exposure.is_internet_exposed:
                continue
            ports_str = ", ".join(str(p) for p in exposure.exposed_ports) or "all"
            matches.append(
                RuleMatch(
                    resource_uid=ec2.resource_uid,
                    title=f"EC2 instance '{ec2.name}' is directly reachable from the internet (ports: {ports_str})",
                    reason=(
                        f"Instance has public IP {ec2.attributes.get('public_ip')}, resides in subnet "
                        f"{ec2.attributes.get('subnet_id')} routed through {exposure.internet_gateway_uid}, "
                        f"and allows public security group ingress."
                    ),
                    impact="Exposed compute instances serve as initial entry points for network compromise and IAM instance-profile credential theft.",
                    confidence=Confidence.CONFIRMED,
                    evidence={
                        "instance_id": ec2.resource_uid,
                        "public_ip": ec2.attributes.get("public_ip"),
                        "subnet_id": ec2.attributes.get("subnet_id"),
                        "route_table_id": exposure.route_table_uid,
                        "internet_gateway_id": exposure.internet_gateway_uid,
                        "exposed_ports": exposure.exposed_ports,
                        "exposed_rules": [
                            serialize_ingress_rule(r) for r in exposure.exposed_rules
                        ],
                    },
                )
            )
        return matches


class ExposedManagementPortsRule:
    metadata = RuleMetadata(
        rule_id="CS-NET-002",
        name="Security Group Exposes Management Ports to Internet",
        description="Detects security groups permitting unrestricted ingress (0.0.0.0/0 or ::/0) on SSH, RDP, Telnet, or WinRM ports.",
        severity=Severity.CRITICAL,
        category=FindingCategory.NETWORK,
        resource_types=(ResourceType.SECURITY_GROUP,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="5.2",
                title="Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports",
            ),
            ComplianceReference(
                framework="CWE",
                identifier="CWE-284",
                title="Improper Access Control",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for sg in ctx.by_type(ResourceType.SECURITY_GROUP):
            rules = extract_public_ingress_rules(sg, unrestricted_only=True)
            mgmt_hits = [
                r
                for r in rules
                if any(port in MANAGEMENT_PORTS for port, _ in r.matched_sensitive_ports)
            ]
            if not mgmt_hits:
                continue
            ports = sorted(
                {
                    f"{port}/{label}"
                    for r in mgmt_hits
                    for port, label in r.matched_sensitive_ports
                    if port in MANAGEMENT_PORTS
                }
            )
            matches.append(
                RuleMatch(
                    resource_uid=sg.resource_uid,
                    title=f"Security group '{sg.name}' exposes management ports ({', '.join(ports)}) to 0.0.0.0/0",
                    reason=f"Unrestricted ingress allows internet hosts to reach administrative services ({', '.join(ports)}).",
                    impact="Exposes remote administration services to credential stuffing, brute force, and remote code execution exploits.",
                    confidence=Confidence.CONFIRMED,
                    evidence={
                        "security_group_id": sg.resource_uid,
                        "exposed_management_ports": ports,
                        "rules": [serialize_ingress_rule(r) for r in mgmt_hits],
                    },
                )
            )
        return matches


class ExposedDatabasePortsRule:
    metadata = RuleMetadata(
        rule_id="CS-NET-003",
        name="Security Group Exposes Database Ports to Internet",
        description="Detects security groups allowing unrestricted ingress (0.0.0.0/0 or ::/0) on database/cache ports (PostgreSQL, MySQL, Redis, MongoDB, etc.).",
        severity=Severity.CRITICAL,
        category=FindingCategory.NETWORK,
        resource_types=(ResourceType.SECURITY_GROUP,),
        references=(
            ComplianceReference(
                framework="CWE",
                identifier="CWE-284",
                title="Improper Access Control",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for sg in ctx.by_type(ResourceType.SECURITY_GROUP):
            rules = extract_public_ingress_rules(sg, unrestricted_only=True)
            db_hits = [
                r
                for r in rules
                if any(port in DATABASE_PORTS for port, _ in r.matched_sensitive_ports)
            ]
            if not db_hits:
                continue
            ports = sorted(
                {
                    f"{port}/{label}"
                    for r in db_hits
                    for port, label in r.matched_sensitive_ports
                    if port in DATABASE_PORTS
                }
            )
            matches.append(
                RuleMatch(
                    resource_uid=sg.resource_uid,
                    title=f"Security group '{sg.name}' exposes database ports ({', '.join(ports)}) to 0.0.0.0/0",
                    reason=f"Unrestricted ingress opens direct access to data-tier ports ({', '.join(ports)}).",
                    impact="Allows direct external attack against database authentication and protocol endpoints.",
                    confidence=Confidence.CONFIRMED,
                    evidence={
                        "security_group_id": sg.resource_uid,
                        "exposed_database_ports": ports,
                        "rules": [serialize_ingress_rule(r) for r in db_hits],
                    },
                )
            )
        return matches


class UnrestrictedAppIngressRule:
    metadata = RuleMetadata(
        rule_id="CS-NET-004",
        name="Security Group Permits Unrestricted 0.0.0.0/0 Ingress on Non-Web Ports",
        description="Flags unrestricted ingress on application ports outside standard 80/443 (defense-in-depth finding).",
        severity=Severity.MEDIUM,
        category=FindingCategory.NETWORK,
        resource_types=(ResourceType.SECURITY_GROUP,),
        references=(
            ComplianceReference(
                framework="CWE",
                identifier="CWE-668",
                title="Exposure of Resource to Wrong Sphere",
            ),
        ),
    )

    _STANDARD_WEB_PORTS = frozenset({80, 443})

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for sg in ctx.by_type(ResourceType.SECURITY_GROUP):
            rules = extract_public_ingress_rules(sg, unrestricted_only=True)
            other_rules = [
                r
                for r in rules
                if not r.matched_sensitive_ports
                and not (
                    r.from_port is not None
                    and r.from_port == r.to_port
                    and r.from_port in self._STANDARD_WEB_PORTS
                )
            ]
            if not other_rules:
                continue
            matches.append(
                RuleMatch(
                    resource_uid=sg.resource_uid,
                    title=f"Security group '{sg.name}' allows unrestricted 0.0.0.0/0 ingress on non-standard ports",
                    reason="Ingress rule specifies 0.0.0.0/0 or ::/0 instead of scoped CIDR blocks or source security groups.",
                    impact="Weakens network segmentation; if a resource using this group moves to a public subnet or receives a public IP, internal ports become exposed.",
                    confidence=Confidence.POTENTIAL,
                    evidence={
                        "security_group_id": sg.resource_uid,
                        "rules": [serialize_ingress_rule(r) for r in other_rules],
                    },
                )
            )
        return matches


class VpcFlowLogsDisabledRule:
    metadata = RuleMetadata(
        rule_id="CS-NET-005",
        name="VPC Flow Logs Disabled",
        description="Detects VPCs without flow logging enabled.",
        severity=Severity.LOW,
        category=FindingCategory.NETWORK,
        resource_types=(ResourceType.VPC,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="3.9",
                title="Ensure VPC flow logging is enabled in all VPCs",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for vpc in ctx.by_type(ResourceType.VPC):
            if vpc.attributes.get("flow_logs_enabled") is False:
                matches.append(
                    RuleMatch(
                        resource_uid=vpc.resource_uid,
                        title=f"VPC '{vpc.name}' does not have flow logs enabled",
                        reason="VPC flow_logs_enabled is false.",
                        impact="Reduces incident response and lateral-movement forensic visibility.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "vpc_id": vpc.resource_uid,
                            "cidr_block": vpc.attributes.get("cidr_block"),
                        },
                    )
                )
        return matches
