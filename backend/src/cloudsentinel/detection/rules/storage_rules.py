from typing import Any

from cloudsentinel.detection.iam_analyzer import extract_statements
from cloudsentinel.domain import (
    AnalysisContextView,
    ComplianceReference,
    Confidence,
    FindingCategory,
    ResourceType,
    RuleMatch,
    RuleMetadata,
    Sensitivity,
    Severity,
)


def _policy_allows_public_principal(policy_doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    public_stmts: list[dict[str, Any]] = []
    for stmt in extract_statements(policy_doc):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        principal = stmt.get("Principal")
        is_wildcard = principal == "*" or (
            isinstance(principal, dict)
            and (
                principal.get("AWS") == "*"
                or (isinstance(principal.get("AWS"), list) and "*" in principal["AWS"])
            )
        )
        if is_wildcard:
            public_stmts.append(stmt)
    return public_stmts


class PublicS3BucketRule:
    metadata = RuleMetadata(
        rule_id="CS-S3-001",
        name="S3 Bucket Publicly Accessible",
        description="Detects S3 buckets with public bucket policies, public ACLs, or disabled Public Access Block controls.",
        severity=Severity.CRITICAL,
        category=FindingCategory.STORAGE,
        resource_types=(ResourceType.S3_BUCKET,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="2.1.5",
                title="Ensure S3 buckets are configured with Block Public Access",
            ),
            ComplianceReference(
                framework="CWE",
                identifier="CWE-732",
                title="Incorrect Permission Assignment for Critical Resource",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for bucket in ctx.by_type(ResourceType.S3_BUCKET):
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
            public_stmts = _policy_allows_public_principal(bucket.attributes.get("bucket_policy"))
            acl_public = bool(
                bucket.attributes.get("acl_public_read")
                or bucket.attributes.get("acl_public_write")
            )

            if pab_all_enabled and not public_stmts and not acl_public:
                continue

            directly_public = (not pab_all_enabled) and (bool(public_stmts) or acl_public)
            if directly_public:
                matches.append(
                    RuleMatch(
                        resource_uid=bucket.resource_uid,
                        title=f"S3 bucket '{bucket.name}' allows unauthenticated public access",
                        reason="Public Access Block is disabled and the bucket policy or ACL grants access to Principal '*'.",
                        impact="Any internet user can read or modify stored objects without AWS authentication.",
                        confidence=Confidence.CONFIRMED,
                        severity_override=Severity.CRITICAL,
                        evidence={
                            "bucket_name": bucket.name,
                            "public_access_block": pab,
                            "public_policy_statements": public_stmts,
                            "acl_public_read": bucket.attributes.get("acl_public_read", False),
                            "acl_public_write": bucket.attributes.get("acl_public_write", False),
                        },
                    )
                )
            elif not pab_all_enabled:
                matches.append(
                    RuleMatch(
                        resource_uid=bucket.resource_uid,
                        title=f"S3 bucket '{bucket.name}' does not enforce full Block Public Access",
                        reason="One or more S3 Block Public Access flags are disabled.",
                        impact="Bucket lacks guardrails preventing accidental public policy or ACL exposure.",
                        confidence=Confidence.CONFIRMED,
                        severity_override=Severity.MEDIUM,
                        evidence={"bucket_name": bucket.name, "public_access_block": pab},
                    )
                )
        return matches


class S3EncryptionDisabledRule:
    metadata = RuleMetadata(
        rule_id="CS-S3-002",
        name="S3 Bucket Default Encryption Disabled",
        description="Detects S3 buckets without server-side encryption enabled.",
        severity=Severity.HIGH,
        category=FindingCategory.STORAGE,
        resource_types=(ResourceType.S3_BUCKET,),
        references=(
            ComplianceReference(
                framework="CWE",
                identifier="CWE-311",
                title="Missing Encryption of Sensitive Data",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for bucket in ctx.by_type(ResourceType.S3_BUCKET):
            if bucket.attributes.get("encryption_enabled") is False:
                matches.append(
                    RuleMatch(
                        resource_uid=bucket.resource_uid,
                        title=f"S3 bucket '{bucket.name}' has server-side encryption disabled",
                        reason="Default bucket encryption is not configured.",
                        impact="Sensitive data stored in the bucket lacks encryption at rest protection and KMS access auditing.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "bucket_name": bucket.name,
                            "encryption_enabled": False,
                            "sensitivity": bucket.sensitivity.value,
                        },
                    )
                )
        return matches


class S3VersioningDisabledRule:
    metadata = RuleMetadata(
        rule_id="CS-S3-003",
        name="Sensitive S3 Bucket Versioning Disabled",
        description="Detects high/critical sensitivity S3 buckets without object versioning.",
        severity=Severity.LOW,
        category=FindingCategory.STORAGE,
        resource_types=(ResourceType.S3_BUCKET,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="2.1.3",
                title="Ensure MFA Delete or Versioning is enabled on critical S3 buckets",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for bucket in ctx.by_type(ResourceType.S3_BUCKET):
            if bucket.sensitivity in {Sensitivity.HIGH, Sensitivity.CRITICAL} and (
                bucket.attributes.get("versioning_enabled") is False
            ):
                matches.append(
                    RuleMatch(
                        resource_uid=bucket.resource_uid,
                        title=f"Sensitive S3 bucket '{bucket.name}' has versioning disabled",
                        reason="Object versioning is disabled on a high/critical sensitivity bucket.",
                        impact="Accidental deletion or ransomware overwrite cannot be recovered via prior object versions.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "bucket_name": bucket.name,
                            "versioning_enabled": False,
                            "sensitivity": bucket.sensitivity.value,
                        },
                    )
                )
        return matches
