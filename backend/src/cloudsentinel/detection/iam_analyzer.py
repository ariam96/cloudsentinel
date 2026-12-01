"""Deterministic AWS IAM policy parser, Allow/Deny evaluator, and privilege escalation analyzer."""

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

_ACCOUNT_ID_RE = re.compile(r"arn:aws[a-z-]*:iam::(\d{12}):")
_BARE_ACCOUNT_RE = re.compile(r"^\d{12}$")

HIGH_IMPACT_SERVICES: frozenset[str] = frozenset(
    {
        "iam",
        "sts",
        "s3",
        "ec2",
        "rds",
        "lambda",
        "kms",
        "secretsmanager",
        "ssm",
        "organizations",
    }
)


@dataclass(frozen=True)
class PrivEscPattern:
    name: str
    required_actions: tuple[str, ...]
    description: str
    impact: str


# Well-known AWS IAM privilege escalation action sets.
PRIVESC_PATTERNS: tuple[PrivEscPattern, ...] = (
    PrivEscPattern(
        name="iam_create_policy_version",
        required_actions=("iam:CreatePolicyVersion",),
        description="Can create a new default managed policy version granting arbitrary privileges.",
        impact="Full administrative compromise of the AWS account.",
    ),
    PrivEscPattern(
        name="iam_attach_role_policy",
        required_actions=("iam:AttachRolePolicy",),
        description="Can attach AdministratorAccess or another privileged managed policy to a role.",
        impact="Privilege escalation to administrative permissions.",
    ),
    PrivEscPattern(
        name="iam_put_role_policy",
        required_actions=("iam:PutRolePolicy",),
        description="Can embed an arbitrary inline administrative policy on an IAM role.",
        impact="Privilege escalation to administrative permissions.",
    ),
    PrivEscPattern(
        name="iam_attach_user_policy",
        required_actions=("iam:AttachUserPolicy",),
        description="Can attach a privileged managed policy directly to an IAM user.",
        impact="Privilege escalation to administrative permissions.",
    ),
    PrivEscPattern(
        name="iam_put_user_policy",
        required_actions=("iam:PutUserPolicy",),
        description="Can write an inline administrative policy onto an IAM user.",
        impact="Privilege escalation to administrative permissions.",
    ),
    PrivEscPattern(
        name="iam_update_assume_role_policy",
        required_actions=("iam:UpdateAssumeRolePolicy",),
        description="Can rewrite a privileged role's trust policy to allow self-assumption.",
        impact="Lateral movement and escalation into any role in the account.",
    ),
    PrivEscPattern(
        name="passrole_ec2_run_instances",
        required_actions=("iam:PassRole", "ec2:RunInstances"),
        description="Can launch an EC2 instance with a privileged IAM instance profile and retrieve its credentials via IMDS.",
        impact="Code execution with the permissions of any passable IAM role.",
    ),
    PrivEscPattern(
        name="passrole_lambda_invoke",
        required_actions=("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
        description="Can deploy and invoke a Lambda function attached to a higher-privileged execution role.",
        impact="Arbitrary code execution with the passed role's permissions.",
    ),
    PrivEscPattern(
        name="iam_create_access_key",
        required_actions=("iam:CreateAccessKey",),
        description="Can mint long-lived API credentials for another IAM user.",
        impact="Account takeover of other IAM users.",
    ),
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    explicit_deny: bool
    conditional: bool
    matched_policy_ids: tuple[str, ...] = ()
    matched_statements: tuple[dict[str, Any], ...] = ()
    caveats: tuple[str, ...] = ()


@dataclass(frozen=True)
class TrustPolicyIssue:
    kind: str  # "public_principal" | "cross_account_no_external_id" | "cross_account_conditional"
    principal: str
    statement: dict[str, Any]
    has_condition: bool
    external_account_id: str | None = None


@dataclass(frozen=True)
class PrivEscFinding:
    pattern: PrivEscPattern
    matched_statements: list[dict[str, Any]] = field(default_factory=list)
    conditional: bool = False


def normalize_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def extract_statements(policy_doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(policy_doc, dict):
        return []
    raw = policy_doc.get("Statement")
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, dict)]
    return []


def iam_action_matches(pattern: str, action: str) -> bool:
    return fnmatchcase(action.lower(), pattern.lower())


def iam_resource_matches(pattern: str, resource_arn: str) -> bool:
    if pattern == "*":
        return True
    return fnmatchcase(resource_arn, pattern)


def _statement_matches_action(stmt: dict[str, Any], action: str) -> bool:
    if "Action" in stmt:
        return any(iam_action_matches(p, action) for p in normalize_list(stmt["Action"]))
    if "NotAction" in stmt:
        return not any(iam_action_matches(p, action) for p in normalize_list(stmt["NotAction"]))
    return False


def _statement_matches_resource(stmt: dict[str, Any], resource_arn: str) -> bool:
    if "Resource" in stmt:
        return any(iam_resource_matches(p, resource_arn) for p in normalize_list(stmt["Resource"]))
    if "NotResource" in stmt:
        return not any(
            iam_resource_matches(p, resource_arn) for p in normalize_list(stmt["NotResource"])
        )
    return False


def evaluate_policy_documents(
    policy_docs: list[tuple[str, dict[str, Any]]],
    *,
    action: str,
    resource_arn: str,
) -> PolicyDecision:
    """Evaluate AWS Allow/Deny precedence across one or more IAM policy documents."""
    unconditional_deny = False
    conditional_deny_caveats: list[str] = []
    allow_policies: list[str] = []
    allow_statements: list[dict[str, Any]] = []
    has_unconditional_allow = False
    allow_caveats: list[str] = []

    for policy_id, doc in policy_docs:
        for stmt in extract_statements(doc):
            effect = str(stmt.get("Effect", "")).lower()
            if not _statement_matches_action(stmt, action):
                continue
            if not _statement_matches_resource(stmt, resource_arn):
                continue

            condition = stmt.get("Condition")
            has_condition = isinstance(condition, dict) and bool(condition)

            if effect == "deny":
                if not has_condition:
                    unconditional_deny = True
                else:
                    conditional_deny_caveats.append(
                        f"Conditional Deny in {policy_id} ({stmt.get('Sid', 'no-sid')})"
                    )
            elif effect == "allow":
                allow_policies.append(policy_id)
                allow_statements.append(stmt)
                if not has_condition:
                    has_unconditional_allow = True
                else:
                    allow_caveats.append(
                        f"Conditional Allow in {policy_id} ({stmt.get('Sid', 'no-sid')})"
                    )

    if unconditional_deny:
        return PolicyDecision(
            allowed=False,
            explicit_deny=True,
            conditional=False,
        )

    if not allow_statements:
        return PolicyDecision(allowed=False, explicit_deny=False, conditional=False)

    is_conditional = (not has_unconditional_allow) or bool(conditional_deny_caveats)
    return PolicyDecision(
        allowed=True,
        explicit_deny=False,
        conditional=is_conditional,
        matched_policy_ids=tuple(dict.fromkeys(allow_policies)),
        matched_statements=tuple(allow_statements),
        caveats=tuple(allow_caveats + conditional_deny_caveats),
    )


def find_full_wildcard_statements(policy_doc: dict[str, Any]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for stmt in extract_statements(policy_doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        actions = normalize_list(stmt.get("Action"))
        resources = normalize_list(stmt.get("Resource"))
        if ("*" in actions or "*:*" in actions) and "*" in resources:
            hits.append(stmt)
    return hits


def find_broad_service_wildcard_statements(policy_doc: dict[str, Any]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for stmt in extract_statements(policy_doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        actions = normalize_list(stmt.get("Action"))
        resources = normalize_list(stmt.get("Resource"))
        if "*" not in resources:
            continue
        if "*" in actions or "*:*" in actions:
            # Handled separately by the full wildcard admin check to avoid duplicate noise.
            continue
        broad_actions = [
            a
            for a in actions
            if a.endswith(":*") and a.split(":", 1)[0].lower() in HIGH_IMPACT_SERVICES
        ]
        if broad_actions:
            hits.append({"statement": stmt, "broad_actions": broad_actions})
    return hits


def detect_privilege_escalation(
    policy_docs: list[tuple[str, dict[str, Any]]],
) -> list[PrivEscFinding]:
    """Check whether effective policy permissions satisfy known IAM privilege escalation sets."""
    findings: list[PrivEscFinding] = []
    for pattern in PRIVESC_PATTERNS:
        decisions = [
            evaluate_policy_documents(policy_docs, action=act, resource_arn="*")
            for act in pattern.required_actions
        ]
        if all(d.allowed for d in decisions):
            matched_stmts: list[dict[str, Any]] = []
            for d in decisions:
                for stmt in d.matched_statements:
                    if stmt not in matched_stmts:
                        matched_stmts.append(stmt)
            findings.append(
                PrivEscFinding(
                    pattern=pattern,
                    matched_statements=matched_stmts,
                    conditional=any(d.conditional for d in decisions),
                )
            )
    return findings


def _extract_principals(raw_principal: Any) -> list[str]:
    if raw_principal == "*":
        return ["*"]
    if isinstance(raw_principal, dict):
        result: list[str] = []
        for key in ("AWS", "Federated", "CanonicalUser"):
            if key in raw_principal:
                result.extend(normalize_list(raw_principal[key]))
        return result
    return normalize_list(raw_principal)


def _condition_has_external_id_or_org(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    for operator_map in condition.values():
        if not isinstance(operator_map, dict):
            continue
        for key in operator_map:
            lowered = str(key).lower()
            if lowered in {"sts:externalid", "aws:principalorgid"}:
                return True
    return False


def analyze_trust_policy(
    trust_doc: dict[str, Any] | None,
    *,
    account_id: str,
) -> list[TrustPolicyIssue]:
    """Identify public or weakly restricted cross-account IAM role trust statements."""
    issues: list[TrustPolicyIssue] = []
    for stmt in extract_statements(trust_doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        condition = stmt.get("Condition")
        has_condition = isinstance(condition, dict) and bool(condition)
        has_external_id = _condition_has_external_id_or_org(condition)

        for principal in _extract_principals(stmt.get("Principal")):
            if principal == "*":
                issues.append(
                    TrustPolicyIssue(
                        kind="public_principal",
                        principal=principal,
                        statement=stmt,
                        has_condition=has_condition,
                    )
                )
                continue

            ext_account: str | None = None
            match = _ACCOUNT_ID_RE.search(principal)
            if match:
                ext_account = match.group(1)
            elif _BARE_ACCOUNT_RE.match(principal):
                ext_account = principal

            if ext_account and ext_account != account_id:
                if not has_condition:
                    issues.append(
                        TrustPolicyIssue(
                            kind="cross_account_no_external_id",
                            principal=principal,
                            statement=stmt,
                            has_condition=False,
                            external_account_id=ext_account,
                        )
                    )
                elif not has_external_id:
                    issues.append(
                        TrustPolicyIssue(
                            kind="cross_account_conditional",
                            principal=principal,
                            statement=stmt,
                            has_condition=True,
                            external_account_id=ext_account,
                        )
                    )
    return issues
