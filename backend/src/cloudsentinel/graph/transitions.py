"""Explicitly conditioned exploitable transition builders for attack-path graphs."""

from dataclasses import dataclass
from typing import Any

from cloudsentinel.detection.context import AnalysisContext
from cloudsentinel.detection.iam_analyzer import (
    analyze_trust_policy,
    detect_privilege_escalation,
    evaluate_policy_documents,
    extract_statements,
    find_full_wildcard_statements,
    normalize_list,
)
from cloudsentinel.detection.network_analyzer import (
    evaluate_ec2_internet_exposure,
    evaluate_rds_internet_exposure,
    rule_exposes_port,
    serialize_ingress_rule,
)
from cloudsentinel.domain import (
    ConditionStatus,
    DiscoveredResource,
    EdgeType,
    ResourceType,
    TransitionCondition,
)

INTERNET_NODE_UID = "internet:0.0.0.0/0"


def external_account_uid(account_id: str) -> str:
    return f"external:account:{account_id}"


@dataclass(frozen=True)
class ExploitableTransition:
    source_uid: str
    target_uid: str
    edge_type: EdgeType
    condition: TransitionCondition
    explanation: str
    referenced_resource_uids: tuple[str, ...] = ()


def _role_trusts_service(role: DiscoveredResource, service_principal: str) -> bool:
    trust_doc = role.attributes.get("assume_role_policy")
    for stmt in extract_statements(trust_doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        principal = stmt.get("Principal")
        if isinstance(principal, dict) and "Service" in principal:
            services = normalize_list(principal["Service"])
            if service_principal in services:
                return True
    return False


def _role_trusts_account_or_principal(
    target_role: DiscoveredResource,
    caller_arn: str,
    caller_account_id: str,
) -> tuple[bool, bool]:
    """Return (allowed, conditional) for whether target_role's trust policy accepts caller."""
    trust_doc = target_role.attributes.get("assume_role_policy")
    root_arn = f"arn:aws:iam::{caller_account_id}:root"
    matched_unconditional = False
    matched_conditional = False

    for stmt in extract_statements(trust_doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        principal = stmt.get("Principal")
        aws_principals: list[str] = []
        if principal == "*":
            aws_principals = ["*"]
        elif isinstance(principal, dict) and "AWS" in principal:
            aws_principals = normalize_list(principal["AWS"])

        if any(p in {"*", caller_arn, root_arn, caller_account_id} for p in aws_principals):
            has_cond = isinstance(stmt.get("Condition"), dict) and bool(stmt.get("Condition"))
            if has_cond:
                matched_conditional = True
            else:
                matched_unconditional = True

    if matched_unconditional:
        return True, False
    if matched_conditional:
        return True, True
    return False, False


def _bucket_is_directly_public(bucket: DiscoveredResource) -> tuple[bool, dict[str, Any]]:
    pab = bucket.attributes.get("public_access_block") or {}
    pab_all_enabled = isinstance(pab, dict) and all(
        pab.get(k) is True
        for k in (
            "block_public_acls",
            "ignore_public_acls",
            "block_public_policy",
            "restrict_public_buckets",
        )
    )
    if pab_all_enabled:
        return False, {}

    public_stmts: list[dict[str, Any]] = []
    for stmt in extract_statements(bucket.attributes.get("bucket_policy")):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        principal = stmt.get("Principal")
        if principal == "*" or (
            isinstance(principal, dict)
            and (
                principal.get("AWS") == "*"
                or (isinstance(principal.get("AWS"), list) and "*" in principal["AWS"])
            )
        ):
            public_stmts.append(stmt)

    acl_public = bool(
        bucket.attributes.get("acl_public_read") or bucket.attributes.get("acl_public_write")
    )
    if not public_stmts and not acl_public:
        return False, {}

    return True, {
        "bucket_name": bucket.name,
        "public_access_block": pab,
        "public_policy_statements": public_stmts,
        "acl_public_read": bucket.attributes.get("acl_public_read", False),
        "acl_public_write": bucket.attributes.get("acl_public_write", False),
    }


def _sg_allows_from_ec2(
    target_sg: DiscoveredResource,
    source_ec2: DiscoveredResource,
    source_subnet_cidr: str | None,
    target_port: int,
) -> dict[str, Any] | None:
    source_sg_ids = set(source_ec2.attributes.get("security_group_ids", []))
    for raw_rule in target_sg.attributes.get("ingress_rules", []):
        if not isinstance(raw_rule, dict):
            continue
        proto = str(raw_rule.get("protocol", "-1"))
        f_port = raw_rule.get("from_port")
        t_port = raw_rule.get("to_port")
        if not rule_exposes_port(
            protocol=proto,
            from_port=f_port if isinstance(f_port, int) else None,
            to_port=t_port if isinstance(t_port, int) else None,
            target_port=target_port,
        ):
            continue

        rule_sgs = set(raw_rule.get("source_sgs", []))
        shared_sgs = sorted(source_sg_ids.intersection(rule_sgs))
        if shared_sgs:
            return {
                "target_sg_uid": target_sg.resource_uid,
                "matched_source_sgs": shared_sgs,
                "port": target_port,
            }

        cidrs = [str(c) for c in raw_rule.get("cidrs", []) if isinstance(c, str)]
        if "0.0.0.0/0" in cidrs or (source_subnet_cidr and source_subnet_cidr in cidrs):
            return {
                "target_sg_uid": target_sg.resource_uid,
                "matched_cidrs": cidrs,
                "port": target_port,
            }
    return None


def build_exploitable_transitions(ctx: AnalysisContext) -> list[ExploitableTransition]:
    """Derive explicitly verified exploitable edges across network and IAM boundaries."""
    transitions: list[ExploitableTransition] = []

    # 1. External internet exposure -> EC2 instances (3-factor verified)
    exposed_ec2_uids: set[str] = set()
    for ec2 in ctx.by_type(ResourceType.EC2_INSTANCE):
        exposure = evaluate_ec2_internet_exposure(ctx, ec2)
        if not exposure.is_internet_exposed:
            continue
        exposed_ec2_uids.add(ec2.resource_uid)
        ports_str = ", ".join(str(p) for p in exposure.exposed_ports) or "all"
        sg_uids = tuple(sorted({r.security_group_uid for r in exposure.exposed_rules}))
        transitions.append(
            ExploitableTransition(
                source_uid=INTERNET_NODE_UID,
                target_uid=ec2.resource_uid,
                edge_type=EdgeType.EXPOSES_TO_INTERNET,
                condition=TransitionCondition(
                    status=ConditionStatus.CONFIRMED,
                    mechanism="internet_ingress_3factor",
                    explicit_deny_checked=False,
                    evidence={
                        "public_ip": ec2.attributes.get("public_ip"),
                        "subnet_id": ec2.attributes.get("subnet_id"),
                        "route_table_id": exposure.route_table_uid,
                        "internet_gateway_id": exposure.internet_gateway_uid,
                        "exposed_ports": exposure.exposed_ports,
                        "exposed_rules": [
                            serialize_ingress_rule(r) for r in exposure.exposed_rules
                        ],
                    },
                ),
                explanation=(
                    f"EC2 instance '{ec2.name}' ({ec2.attributes.get('public_ip')}) is reachable from "
                    f"the internet on port(s) {ports_str} via {exposure.internet_gateway_uid} and "
                    f"security group(s) {', '.join(sg_uids)}."
                ),
                referenced_resource_uids=sg_uids,
            )
        )

    # 2. External internet exposure -> RDS databases (3-factor verified)
    for rds in ctx.by_type(ResourceType.RDS_INSTANCE):
        exposure = evaluate_rds_internet_exposure(ctx, rds)
        if not exposure.is_internet_exposed:
            continue
        sg_uids = tuple(sorted({r.security_group_uid for r in exposure.exposed_rules}))
        port = rds.attributes.get("port", 5432)
        transitions.append(
            ExploitableTransition(
                source_uid=INTERNET_NODE_UID,
                target_uid=rds.resource_uid,
                edge_type=EdgeType.EXPOSES_TO_INTERNET,
                condition=TransitionCondition(
                    status=ConditionStatus.CONFIRMED,
                    mechanism="rds_public_endpoint",
                    evidence={
                        "publicly_accessible": True,
                        "port": port,
                        "route_table_id": exposure.route_table_uid,
                        "internet_gateway_id": exposure.internet_gateway_uid,
                        "exposed_rules": [
                            serialize_ingress_rule(r) for r in exposure.exposed_rules
                        ],
                    },
                ),
                explanation=(
                    f"RDS database '{rds.name}' is marked PubliclyAccessible in a public subnet routed "
                    f"through {exposure.internet_gateway_uid} with port {port} open to the internet."
                ),
                referenced_resource_uids=sg_uids,
            )
        )

    # 3. External internet exposure -> Public S3 buckets
    for bucket in ctx.by_type(ResourceType.S3_BUCKET):
        is_pub, ev = _bucket_is_directly_public(bucket)
        if not is_pub:
            continue
        transitions.append(
            ExploitableTransition(
                source_uid=INTERNET_NODE_UID,
                target_uid=bucket.resource_uid,
                edge_type=EdgeType.EXPOSES_TO_INTERNET,
                condition=TransitionCondition(
                    status=ConditionStatus.CONFIRMED,
                    mechanism="s3_public_policy_or_acl",
                    evidence=ev,
                ),
                explanation=(
                    f"S3 bucket '{bucket.name}' has Public Access Block disabled and grants "
                    f"unauthenticated public access via bucket policy or ACL."
                ),
            )
        )

    # 4. External internet exposure -> Lambda functions with unauthenticated Function URL
    for fn in ctx.by_type(ResourceType.LAMBDA_FUNCTION):
        if str(fn.attributes.get("function_url_auth_type", "")).upper() != "NONE":
            continue
        transitions.append(
            ExploitableTransition(
                source_uid=INTERNET_NODE_UID,
                target_uid=fn.resource_uid,
                edge_type=EdgeType.EXPOSES_TO_INTERNET,
                condition=TransitionCondition(
                    status=ConditionStatus.CONFIRMED,
                    mechanism="lambda_public_function_url",
                    evidence={
                        "function_url": fn.attributes.get("function_url"),
                        "function_url_auth_type": "NONE",
                    },
                ),
                explanation=(
                    f"Lambda function '{fn.name}' exposes an unauthenticated Function URL "
                    f"(AuthType='NONE') invocable directly from the internet."
                ),
            )
        )

    # 5. External principals -> IAM Roles with public or unguarded cross-account trust policies
    for role in ctx.by_type(ResourceType.IAM_ROLE):
        trust_doc = role.attributes.get("assume_role_policy")
        if not isinstance(trust_doc, dict):
            continue
        for issue in analyze_trust_policy(trust_doc, account_id=role.account_id):
            origin = (
                INTERNET_NODE_UID
                if issue.kind == "public_principal"
                else external_account_uid(issue.external_account_id or "unknown")
            )
            cond_status = (
                ConditionStatus.CONDITIONAL
                if issue.kind == "cross_account_conditional"
                else ConditionStatus.CONFIRMED
            )
            caveats = (
                ["Trust policy has non-ExternalId Condition keys that may restrict callers."]
                if issue.has_condition
                else []
            )
            transitions.append(
                ExploitableTransition(
                    source_uid=origin,
                    target_uid=role.resource_uid,
                    edge_type=EdgeType.CAN_ASSUME_ROLE,
                    condition=TransitionCondition(
                        status=cond_status,
                        mechanism=issue.kind,
                        explicit_deny_checked=True,
                        caveats=caveats,
                        evidence={
                            "principal": issue.principal,
                            "external_account_id": issue.external_account_id,
                            "statement": issue.statement,
                        },
                    ),
                    explanation=(
                        f"External principal '{issue.principal}' can assume IAM role '{role.name}' "
                        f"via sts:AssumeRole without an ExternalId/OrgID safeguard."
                    ),
                )
            )

    # 6. EC2 Instance -> Attached IAM Instance Profile Role
    for ec2 in ctx.by_type(ResourceType.EC2_INSTANCE):
        role_arn = ec2.attributes.get("iam_instance_profile_role_arn")
        if not isinstance(role_arn, str):
            continue
        attached_role = ctx.get_resource(role_arn)
        if attached_role is None or attached_role.resource_type != ResourceType.IAM_ROLE:
            continue
        if not _role_trusts_service(attached_role, "ec2.amazonaws.com"):
            continue
        http_tokens = str(ec2.attributes.get("http_tokens", "optional")).lower()
        imds_note = (
            "IMDSv1 is permitted (http_tokens=optional), enabling SSRF credential theft."
            if http_tokens != "required"
            else "Credentials are obtainable via instance metadata after host compromise."
        )
        transitions.append(
            ExploitableTransition(
                source_uid=ec2.resource_uid,
                target_uid=attached_role.resource_uid,
                edge_type=EdgeType.ASSUMES_INSTANCE_PROFILE,
                condition=TransitionCondition(
                    status=ConditionStatus.CONFIRMED,
                    mechanism="ec2_instance_profile",
                    explicit_deny_checked=True,
                    evidence={
                        "instance_id": ec2.resource_uid,
                        "role_arn": attached_role.resource_uid,
                        "http_tokens": http_tokens,
                    },
                ),
                explanation=(
                    f"EC2 instance '{ec2.name}' attaches instance profile role '{attached_role.name}'. "
                    f"{imds_note}"
                ),
            )
        )

    # 7. Lambda Function -> Execution IAM Role
    for fn in ctx.by_type(ResourceType.LAMBDA_FUNCTION):
        role_arn = fn.attributes.get("role_arn")
        if not isinstance(role_arn, str):
            continue
        exec_role = ctx.get_resource(role_arn)
        if exec_role is None or exec_role.resource_type != ResourceType.IAM_ROLE:
            continue
        if not _role_trusts_service(exec_role, "lambda.amazonaws.com"):
            continue
        transitions.append(
            ExploitableTransition(
                source_uid=fn.resource_uid,
                target_uid=exec_role.resource_uid,
                edge_type=EdgeType.CAN_ASSUME_ROLE,
                condition=TransitionCondition(
                    status=ConditionStatus.CONFIRMED,
                    mechanism="lambda_execution_role",
                    explicit_deny_checked=True,
                    evidence={"function_arn": fn.resource_uid, "role_arn": exec_role.resource_uid},
                ),
                explanation=(
                    f"Lambda function '{fn.name}' executes with IAM role '{exec_role.name}', exposing "
                    f"the role's permissions to function callers or code exploitation."
                ),
            )
        )

    # 8. Internal VPC lateral network reachability (Exposed EC2 -> RDS via SG rules)
    for ec2 in ctx.by_type(ResourceType.EC2_INSTANCE):
        if ec2.resource_uid not in exposed_ec2_uids:
            continue
        ec2_vpc = ec2.attributes.get("vpc_id")
        subnet = (
            ctx.get_resource(str(ec2.attributes.get("subnet_id")))
            if ec2.attributes.get("subnet_id")
            else None
        )
        subnet_cidr = (
            str(subnet.attributes.get("cidr_block"))
            if subnet is not None and subnet.attributes.get("cidr_block")
            else None
        )
        for rds in ctx.by_type(ResourceType.RDS_INSTANCE):
            if rds.attributes.get("vpc_id") != ec2_vpc:
                continue
            port = rds.attributes.get("port")
            target_port = int(port) if isinstance(port, int) else 5432
            for sg in ctx.security_groups_for_resource(rds):
                match = _sg_allows_from_ec2(sg, ec2, subnet_cidr, target_port)
                if match is not None:
                    transitions.append(
                        ExploitableTransition(
                            source_uid=ec2.resource_uid,
                            target_uid=rds.resource_uid,
                            edge_type=EdgeType.CAN_REACH_NETWORK,
                            condition=TransitionCondition(
                                status=ConditionStatus.CONDITIONAL,
                                mechanism="vpc_sg_lateral_reachability",
                                caveats=[
                                    "Network reachability confirmed; database authentication is still required unless credentials are recovered."
                                ],
                                evidence=match,
                            ),
                            explanation=(
                                f"Compromised EC2 instance '{ec2.name}' has network reachability "
                                f"inside VPC {ec2_vpc} to RDS '{rds.name}' on port {target_port} via {sg.resource_uid}."
                            ),
                            referenced_resource_uids=(sg.resource_uid,),
                        )
                    )
                    break

    # 9. IAM Principal (Role / User) -> S3 Buckets, RDS Databases, Role Chaining & PrivEsc
    s3_buckets = ctx.by_type(ResourceType.S3_BUCKET)
    rds_instances = ctx.by_type(ResourceType.RDS_INSTANCE)
    iam_roles = ctx.by_type(ResourceType.IAM_ROLE)
    principals = [*iam_roles, *ctx.by_type(ResourceType.IAM_USER)]

    for principal in principals:
        policy_docs = ctx.attached_policies_for_principal(principal)
        if not policy_docs:
            continue

        # 9a. Principal -> S3 Bucket read/list access (evaluates explicit Deny)
        for bucket in s3_buckets:
            obj_decision = evaluate_policy_documents(
                policy_docs,
                action="s3:GetObject",
                resource_arn=f"{bucket.resource_uid}/*",
            )
            if not obj_decision.allowed:
                continue
            status = (
                ConditionStatus.CONDITIONAL
                if obj_decision.conditional
                else ConditionStatus.CONFIRMED
            )
            transitions.append(
                ExploitableTransition(
                    source_uid=principal.resource_uid,
                    target_uid=bucket.resource_uid,
                    edge_type=EdgeType.CAN_READ_BUCKET,
                    condition=TransitionCondition(
                        status=status,
                        mechanism="iam_s3_get_object",
                        explicit_deny_checked=True,
                        caveats=list(obj_decision.caveats),
                        evidence={
                            "action": "s3:GetObject",
                            "target_arn": f"{bucket.resource_uid}/*",
                            "matched_policies": list(obj_decision.matched_policy_ids),
                            "matched_statements": list(obj_decision.matched_statements),
                        },
                    ),
                    explanation=(
                        f"IAM identity '{principal.name}' is permitted to call s3:GetObject on "
                        f"bucket '{bucket.name}' (no matching explicit Deny)."
                    ),
                    referenced_resource_uids=obj_decision.matched_policy_ids,
                )
            )

        # 9b. Principal -> RDS access via RDS control/data plane permissions
        for rds in rds_instances:
            rds_decision = None
            matched_action = ""
            for candidate_action in (
                "rds:ModifyDBInstance",
                "rds:CreateDBSnapshot",
                "rds-db:connect",
            ):
                dec = evaluate_policy_documents(
                    policy_docs, action=candidate_action, resource_arn=rds.resource_uid
                )
                if dec.allowed:
                    rds_decision = dec
                    matched_action = candidate_action
                    break

            if rds_decision is not None:
                status = (
                    ConditionStatus.CONDITIONAL
                    if rds_decision.conditional
                    else ConditionStatus.CONFIRMED
                )
                transitions.append(
                    ExploitableTransition(
                        source_uid=principal.resource_uid,
                        target_uid=rds.resource_uid,
                        edge_type=EdgeType.CAN_ACCESS_DB,
                        condition=TransitionCondition(
                            status=status,
                            mechanism="iam_rds_access",
                            explicit_deny_checked=True,
                            caveats=list(rds_decision.caveats),
                            evidence={
                                "action": matched_action,
                                "target_arn": rds.resource_uid,
                                "matched_policies": list(rds_decision.matched_policy_ids),
                                "matched_statements": list(rds_decision.matched_statements),
                            },
                        ),
                        explanation=(
                            f"IAM identity '{principal.name}' is permitted to invoke "
                            f"{matched_action} on RDS instance '{rds.name}', enabling password "
                            f"reset, snapshot exfiltration, or direct DB access."
                        ),
                        referenced_resource_uids=rds_decision.matched_policy_ids,
                    )
                )

        # 9c. Principal -> Another IAM Role via sts:AssumeRole (verified on both caller & trust policy)
        for target_role in iam_roles:
            if target_role.resource_uid == principal.resource_uid:
                continue
            caller_dec = evaluate_policy_documents(
                policy_docs, action="sts:AssumeRole", resource_arn=target_role.resource_uid
            )
            if not caller_dec.allowed:
                continue
            trust_ok, trust_cond = _role_trusts_account_or_principal(
                target_role, principal.resource_uid, principal.account_id
            )
            if not trust_ok:
                continue
            is_cond = caller_dec.conditional or trust_cond
            transitions.append(
                ExploitableTransition(
                    source_uid=principal.resource_uid,
                    target_uid=target_role.resource_uid,
                    edge_type=EdgeType.CAN_ASSUME_ROLE,
                    condition=TransitionCondition(
                        status=ConditionStatus.CONDITIONAL
                        if is_cond
                        else ConditionStatus.CONFIRMED,
                        mechanism="iam_role_chaining",
                        explicit_deny_checked=True,
                        caveats=list(caller_dec.caveats),
                        evidence={
                            "caller_arn": principal.resource_uid,
                            "target_role_arn": target_role.resource_uid,
                            "matched_policies": list(caller_dec.matched_policy_ids),
                            "matched_statements": list(caller_dec.matched_statements),
                        },
                    ),
                    explanation=(
                        f"IAM identity '{principal.name}' can assume role '{target_role.name}' "
                        f"because both caller sts:AssumeRole permission and target trust policy match."
                    ),
                    referenced_resource_uids=caller_dec.matched_policy_ids,
                )
            )

        # 9d. Privilege escalation via iam:PassRole + ec2:RunInstances -> EC2-assumable roles
        privesc_hits = detect_privilege_escalation(policy_docs)
        privesc_names = {h.pattern.name for h in privesc_hits}
        if "passrole_ec2_run_instances" in privesc_names:
            for target_role in iam_roles:
                if target_role.resource_uid == principal.resource_uid:
                    continue
                if not _role_trusts_service(target_role, "ec2.amazonaws.com"):
                    continue
                pass_dec = evaluate_policy_documents(
                    policy_docs, action="iam:PassRole", resource_arn=target_role.resource_uid
                )
                if not pass_dec.allowed:
                    continue
                transitions.append(
                    ExploitableTransition(
                        source_uid=principal.resource_uid,
                        target_uid=target_role.resource_uid,
                        edge_type=EdgeType.CAN_ESCALATE_TO,
                        condition=TransitionCondition(
                            status=(
                                ConditionStatus.CONDITIONAL
                                if pass_dec.conditional
                                else ConditionStatus.CONFIRMED
                            ),
                            mechanism="passrole_ec2_escalation",
                            explicit_deny_checked=True,
                            caveats=list(pass_dec.caveats),
                            evidence={
                                "pattern": "passrole_ec2_run_instances",
                                "target_role_arn": target_role.resource_uid,
                                "matched_policies": list(pass_dec.matched_policy_ids),
                            },
                        ),
                        explanation=(
                            f"IAM identity '{principal.name}' holds iam:PassRole + ec2:RunInstances "
                            f"and can launch an EC2 instance with role '{target_role.name}'."
                        ),
                        referenced_resource_uids=pass_dec.matched_policy_ids,
                    )
                )

        # 9e. Direct IAM self-escalation (AttachRolePolicy / PutRolePolicy / CreatePolicyVersion)
        has_admin_escalation = bool(
            privesc_names.intersection(
                {"iam_attach_role_policy", "iam_put_role_policy", "iam_create_policy_version"}
            )
        )
        has_full_admin = any(find_full_wildcard_statements(doc) for _pid, doc in policy_docs)
        if has_admin_escalation and not has_full_admin:
            # An identity that can attach/write arbitrary admin policies can escalate to
            # any sensitive bucket or database in the account not already linked directly.
            existing_targets = {
                t.target_uid for t in transitions if t.source_uid == principal.resource_uid
            }
            policy_ids = tuple(pid for pid, _doc in policy_docs)
            for target in [*s3_buckets, *rds_instances]:
                if target.resource_uid in existing_targets:
                    continue
                transitions.append(
                    ExploitableTransition(
                        source_uid=principal.resource_uid,
                        target_uid=target.resource_uid,
                        edge_type=EdgeType.CAN_ESCALATE_TO,
                        condition=TransitionCondition(
                            status=ConditionStatus.CONFIRMED,
                            mechanism="iam_policy_mutation_privesc",
                            explicit_deny_checked=True,
                            evidence={
                                "patterns": sorted(privesc_names),
                                "matched_policies": list(policy_ids),
                                "target_arn": target.resource_uid,
                            },
                        ),
                        explanation=(
                            f"IAM identity '{principal.name}' holds IAM policy-mutation permissions "
                            f"({', '.join(sorted(privesc_names))}), enabling escalation to account "
                            f"administrator and access to '{target.name}'."
                        ),
                        referenced_resource_uids=policy_ids,
                    )
                )

    return transitions
