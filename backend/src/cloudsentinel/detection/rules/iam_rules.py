from cloudsentinel.detection.iam_analyzer import (
    analyze_trust_policy,
    detect_privilege_escalation,
    find_broad_service_wildcard_statements,
    find_full_wildcard_statements,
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


class WildcardAdminPolicyRule:
    metadata = RuleMetadata(
        rule_id="CS-IAM-001",
        name="IAM Policy Grants Full Wildcard Administrator Privileges",
        description="Detects IAM policies allowing Action:'*' on Resource:'*'.",
        severity=Severity.CRITICAL,
        category=FindingCategory.IAM,
        resource_types=(ResourceType.IAM_POLICY,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="1.16",
                title="Ensure IAM policies that allow full '*:*' administrative privileges are not attached",
            ),
            ComplianceReference(
                framework="CWE",
                identifier="CWE-269",
                title="Improper Privilege Management",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for policy in ctx.by_type(ResourceType.IAM_POLICY):
            doc = policy.attributes.get("document")
            if not isinstance(doc, dict):
                continue
            hits = find_full_wildcard_statements(doc)
            if not hits:
                continue
            has_only_conditional = all(
                isinstance(s.get("Condition"), dict) and bool(s.get("Condition")) for s in hits
            )
            matches.append(
                RuleMatch(
                    resource_uid=policy.resource_uid,
                    title=f"IAM policy '{policy.name}' grants unrestricted '*:*' admin permissions",
                    reason="One or more Allow statements specify wildcard Action ('*') on wildcard Resource ('*').",
                    impact="Any principal with this policy has unrestricted administrative control across the AWS account.",
                    confidence=Confidence.POTENTIAL
                    if has_only_conditional
                    else Confidence.CONFIRMED,
                    evidence={
                        "policy_arn": policy.resource_uid,
                        "matched_statements": hits,
                    },
                )
            )
        return matches


class BroadServiceWildcardPolicyRule:
    metadata = RuleMetadata(
        rule_id="CS-IAM-002",
        name="IAM Policy Grants Broad Service Wildcard on All Resources",
        description="Detects Allow statements granting high-impact service wildcards (e.g. s3:*, iam:*, rds:*) on Resource:'*'.",
        severity=Severity.HIGH,
        category=FindingCategory.IAM,
        resource_types=(ResourceType.IAM_POLICY,),
        references=(
            ComplianceReference(
                framework="CWE",
                identifier="CWE-250",
                title="Execution with Unnecessary Privileges",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for policy in ctx.by_type(ResourceType.IAM_POLICY):
            doc = policy.attributes.get("document")
            if not isinstance(doc, dict):
                continue
            hits = find_broad_service_wildcard_statements(doc)
            if not hits:
                continue
            actions = sorted({a for h in hits for a in h["broad_actions"]})
            matches.append(
                RuleMatch(
                    resource_uid=policy.resource_uid,
                    title=f"IAM policy '{policy.name}' grants broad service wildcards ({', '.join(actions)}) on '*'",
                    reason=f"Policy allows {', '.join(actions)} across all resources ('*') without resource scoping.",
                    impact="Compromised identities holding this policy can read, alter, or destroy all resources in the affected AWS services.",
                    confidence=Confidence.CONFIRMED,
                    evidence={
                        "policy_arn": policy.resource_uid,
                        "broad_actions": actions,
                        "matched_statements": [h["statement"] for h in hits],
                    },
                )
            )
        return matches


class PrivilegeEscalationPolicyRule:
    metadata = RuleMetadata(
        rule_id="CS-IAM-003",
        name="IAM Policy Enables Privilege Escalation Path",
        description="Detects IAM action combinations that allow a principal to escalate to higher or administrative privileges.",
        severity=Severity.CRITICAL,
        category=FindingCategory.IAM,
        resource_types=(ResourceType.IAM_POLICY,),
        references=(
            ComplianceReference(
                framework="MITRE ATT&CK",
                identifier="T1098",
                title="Account Manipulation / Cloud Privilege Escalation",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for policy in ctx.by_type(ResourceType.IAM_POLICY):
            doc = policy.attributes.get("document")
            if not isinstance(doc, dict):
                continue
            if find_full_wildcard_statements(doc):
                # Already reported as full admin wildcard by CS-IAM-001.
                continue
            privesc_hits = detect_privilege_escalation([(policy.resource_uid, doc)])
            if not privesc_hits:
                continue
            pattern_names = [p.pattern.name for p in privesc_hits]
            all_conditional = all(p.conditional for p in privesc_hits)
            matches.append(
                RuleMatch(
                    resource_uid=policy.resource_uid,
                    title=f"IAM policy '{policy.name}' enables privilege escalation ({', '.join(pattern_names)})",
                    reason="; ".join(p.pattern.description for p in privesc_hits),
                    impact=privesc_hits[0].pattern.impact,
                    confidence=Confidence.POTENTIAL if all_conditional else Confidence.CONFIRMED,
                    evidence={
                        "policy_arn": policy.resource_uid,
                        "escalation_patterns": [
                            {
                                "name": p.pattern.name,
                                "required_actions": list(p.pattern.required_actions),
                                "conditional": p.conditional,
                            }
                            for p in privesc_hits
                        ],
                        "matched_statements": [
                            stmt for p in privesc_hits for stmt in p.matched_statements
                        ],
                    },
                )
            )
        return matches


class RiskyRoleTrustPolicyRule:
    metadata = RuleMetadata(
        rule_id="CS-IAM-004",
        name="Risky IAM Role Trust Policy",
        description="Detects IAM roles trusting public wildcard principals ('*') or external AWS accounts without sts:ExternalId or aws:PrincipalOrgID.",
        severity=Severity.HIGH,
        category=FindingCategory.IAM,
        resource_types=(ResourceType.IAM_ROLE,),
        references=(
            ComplianceReference(
                framework="MITRE ATT&CK",
                identifier="T1199",
                title="Trusted Relationship Abuse",
            ),
            ComplianceReference(
                framework="CWE",
                identifier="CWE-863",
                title="Incorrect Authorization",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for role in ctx.by_type(ResourceType.IAM_ROLE):
            trust_doc = role.attributes.get("assume_role_policy")
            if not isinstance(trust_doc, dict):
                continue
            issues = analyze_trust_policy(trust_doc, account_id=role.account_id)
            if not issues:
                continue

            has_public = any(i.kind == "public_principal" for i in issues)
            all_conditional = all(i.kind == "cross_account_conditional" for i in issues)
            severity_override = Severity.CRITICAL if has_public else Severity.HIGH
            confidence = Confidence.POTENTIAL if all_conditional else Confidence.CONFIRMED

            principals = [i.principal for i in issues]
            matches.append(
                RuleMatch(
                    resource_uid=role.resource_uid,
                    title=f"IAM role '{role.name}' has a risky trust policy ({', '.join(principals)})",
                    reason=(
                        "Role trust policy allows sts:AssumeRole from a wildcard public principal."
                        if has_public
                        else "Role allows cross-account assumption without an sts:ExternalId or aws:PrincipalOrgID guard."
                    ),
                    impact="External attackers or confused-deputy callers may assume this role and inherit all attached permissions.",
                    confidence=confidence,
                    severity_override=severity_override,
                    evidence={
                        "role_arn": role.resource_uid,
                        "issues": [
                            {
                                "kind": i.kind,
                                "principal": i.principal,
                                "external_account_id": i.external_account_id,
                                "has_condition": i.has_condition,
                                "statement": i.statement,
                            }
                            for i in issues
                        ],
                    },
                )
            )
        return matches


class StaleAccessKeyRule:
    metadata = RuleMetadata(
        rule_id="CS-IAM-005",
        name="Stale or Unused Active IAM Access Key",
        description="Flags active IAM user access keys unused for 90+ days as potential excess privilege / credential hygiene risk.",
        severity=Severity.MEDIUM,
        category=FindingCategory.IAM,
        resource_types=(ResourceType.IAM_USER,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="1.12",
                title="Ensure credentials unused for 45+ days are disabled",
            ),
        ),
    )

    STALE_DAYS_THRESHOLD = 90

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for user in ctx.by_type(ResourceType.IAM_USER):
            stale_keys = []
            for key in user.attributes.get("access_keys", []):
                if not isinstance(key, dict):
                    continue
                if str(key.get("status", "")).lower() != "active":
                    continue
                days_unused = key.get("days_since_last_used")
                days_created = key.get("days_since_created")
                if (isinstance(days_unused, int) and days_unused >= self.STALE_DAYS_THRESHOLD) or (
                    days_unused is None
                    and isinstance(days_created, int)
                    and days_created >= self.STALE_DAYS_THRESHOLD
                ):
                    stale_keys.append(key)
            if not stale_keys:
                continue
            matches.append(
                RuleMatch(
                    resource_uid=user.resource_uid,
                    title=f"IAM user '{user.name}' has {len(stale_keys)} active access key(s) unused for 90+ days",
                    reason="Active long-lived API keys have not been used in at least 90 days, indicating likely unused credentials or overly broad standing access.",
                    impact="Forgotten static IAM keys increase the blast radius if leaked from legacy scripts or CI logs.",
                    confidence=Confidence.POTENTIAL,
                    evidence={"user_arn": user.resource_uid, "stale_keys": stale_keys},
                )
            )
        return matches


class ConsoleUserWithoutMfaRule:
    metadata = RuleMetadata(
        rule_id="CS-IAM-006",
        name="IAM Console User Missing MFA",
        description="Detects IAM users with console password access enabled and MFA disabled.",
        severity=Severity.HIGH,
        category=FindingCategory.IAM,
        resource_types=(ResourceType.IAM_USER,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="1.10",
                title="Ensure multi-factor authentication (MFA) is enabled for all IAM users with a console password",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for user in ctx.by_type(ResourceType.IAM_USER):
            if (
                user.attributes.get("password_enabled") is True
                and user.attributes.get("mfa_enabled") is False
            ):
                matches.append(
                    RuleMatch(
                        resource_uid=user.resource_uid,
                        title=f"IAM console user '{user.name}' does not have MFA enabled",
                        reason="Console login password is active while hardware/virtual MFA is disabled.",
                        impact="Stolen or phished password alone grants full interactive AWS Console access.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "user_arn": user.resource_uid,
                            "console_login_enabled": True,
                            "mfa_enabled": False,
                        },
                    )
                )
        return matches
