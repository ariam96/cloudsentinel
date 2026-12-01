from cloudsentinel.detection.network_analyzer import (
    evaluate_rds_internet_exposure,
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
    Sensitivity,
    Severity,
)


class PublicRdsInstanceRule:
    metadata = RuleMetadata(
        rule_id="CS-RDS-001",
        name="Publicly Accessible RDS Database Instance",
        description="Detects RDS instances marked PubliclyAccessible and checks whether subnet routing and security groups expose the database port to the internet.",
        severity=Severity.CRITICAL,
        category=FindingCategory.DATABASE,
        resource_types=(ResourceType.RDS_INSTANCE,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="2.3.3",
                title="Ensure public access is not given to RDS instances",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rds in ctx.by_type(ResourceType.RDS_INSTANCE):
            if rds.attributes.get("publicly_accessible") is not True:
                continue
            exposure = evaluate_rds_internet_exposure(ctx, rds)
            severity = Severity.CRITICAL if exposure.is_internet_exposed else Severity.HIGH
            reason = (
                f"RDS instance has publicly_accessible=true in a subnet routed to {exposure.internet_gateway_uid} "
                f"with public SG ingress on port {rds.attributes.get('port')}."
                if exposure.is_internet_exposed
                else "RDS instance has publicly_accessible=true, assigning a public DNS endpoint even if network controls currently filter traffic."
            )
            matches.append(
                RuleMatch(
                    resource_uid=rds.resource_uid,
                    title=f"RDS instance '{rds.name}' is configured as publicly accessible",
                    reason=reason,
                    impact="Database endpoints reachable from external networks risk credential brute-force and direct data exfiltration.",
                    confidence=Confidence.CONFIRMED,
                    severity_override=severity,
                    evidence={
                        "rds_arn": rds.resource_uid,
                        "engine": rds.attributes.get("engine"),
                        "port": rds.attributes.get("port"),
                        "publicly_accessible": True,
                        "internet_reachable": exposure.is_internet_exposed,
                        "internet_gateway_id": exposure.internet_gateway_uid,
                        "exposed_rules": [
                            serialize_ingress_rule(r) for r in exposure.exposed_rules
                        ],
                    },
                )
            )
        return matches


class RdsEncryptionDisabledRule:
    metadata = RuleMetadata(
        rule_id="CS-RDS-002",
        name="RDS Storage Encryption Disabled",
        description="Detects RDS instances whose underlying storage volumes are not encrypted at rest.",
        severity=Severity.HIGH,
        category=FindingCategory.DATABASE,
        resource_types=(ResourceType.RDS_INSTANCE,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="2.3.1",
                title="Ensure encryption-at-rest is enabled for RDS instances",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rds in ctx.by_type(ResourceType.RDS_INSTANCE):
            if rds.attributes.get("storage_encrypted") is False:
                matches.append(
                    RuleMatch(
                        resource_uid=rds.resource_uid,
                        title=f"RDS instance '{rds.name}' does not have storage encryption enabled",
                        reason="storage_encrypted is false on the RDS instance.",
                        impact="Database storage, automated backups, and snapshots lack KMS encryption at rest.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "rds_arn": rds.resource_uid,
                            "storage_encrypted": False,
                        },
                    )
                )
        return matches


class RdsDeletionProtectionDisabledRule:
    metadata = RuleMetadata(
        rule_id="CS-RDS-003",
        name="RDS Deletion Protection Disabled on Sensitive Database",
        description="Detects high/critical sensitivity RDS instances without deletion protection.",
        severity=Severity.MEDIUM,
        category=FindingCategory.DATABASE,
        resource_types=(ResourceType.RDS_INSTANCE,),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rds in ctx.by_type(ResourceType.RDS_INSTANCE):
            if rds.sensitivity in {Sensitivity.HIGH, Sensitivity.CRITICAL} and (
                rds.attributes.get("deletion_protection") is False
            ):
                matches.append(
                    RuleMatch(
                        resource_uid=rds.resource_uid,
                        title=f"RDS instance '{rds.name}' has deletion protection disabled",
                        reason="deletion_protection is false on a high/critical sensitivity database.",
                        impact="Accidental API call or compromised IAM credentials can permanently delete the database.",
                        confidence=Confidence.CONFIRMED,
                        evidence={"rds_arn": rds.resource_uid, "deletion_protection": False},
                    )
                )
        return matches


class UnencryptedEbsVolumeRule:
    metadata = RuleMetadata(
        rule_id="CS-EBS-001",
        name="Unencrypted EBS Volume",
        description="Detects Amazon EBS volumes without encryption at rest.",
        severity=Severity.MEDIUM,
        category=FindingCategory.COMPUTE,
        resource_types=(ResourceType.EBS_VOLUME,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="2.2.1",
                title="Ensure EBS volume encryption is enabled",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for vol in ctx.by_type(ResourceType.EBS_VOLUME):
            if vol.attributes.get("encrypted") is False:
                matches.append(
                    RuleMatch(
                        resource_uid=vol.resource_uid,
                        title=f"EBS volume '{vol.name}' ({vol.resource_uid}) is unencrypted",
                        reason="Volume encrypted flag is false.",
                        impact="Snapshots derived from this volume are unencrypted, increasing data exposure risk.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "volume_id": vol.resource_uid,
                            "encrypted": False,
                            "attached_instance_ids": vol.attributes.get(
                                "attached_instance_ids", []
                            ),
                        },
                    )
                )
        return matches


class Ec2ImdsV2NotEnforcedRule:
    metadata = RuleMetadata(
        rule_id="CS-EC2-001",
        name="EC2 Instance Does Not Require IMDSv2",
        description="Detects EC2 instances allowing IMDSv1 (http_tokens != 'required'), increasing SSRF credential theft risk.",
        severity=Severity.MEDIUM,
        category=FindingCategory.COMPUTE,
        resource_types=(ResourceType.EC2_INSTANCE,),
        references=(
            ComplianceReference(
                framework="CIS AWS",
                identifier="5.6",
                title="Ensure EC2 Metadata Service only allows IMDSv2",
            ),
            ComplianceReference(
                framework="MITRE ATT&CK",
                identifier="T1552.005",
                title="Cloud Instance Metadata API",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for ec2 in ctx.by_type(ResourceType.EC2_INSTANCE):
            tokens = str(ec2.attributes.get("http_tokens", "optional")).lower()
            if tokens != "required":
                matches.append(
                    RuleMatch(
                        resource_uid=ec2.resource_uid,
                        title=f"EC2 instance '{ec2.name}' permits IMDSv1 (http_tokens={tokens})",
                        reason="Instance metadata service does not require session tokens (IMDSv2).",
                        impact="Server-side request forgery (SSRF) vulnerabilities can directly extract temporary IAM role credentials from 169.254.169.254.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "instance_id": ec2.resource_uid,
                            "http_tokens": tokens,
                            "iam_instance_profile_role_arn": ec2.attributes.get(
                                "iam_instance_profile_role_arn"
                            ),
                        },
                    )
                )
        return matches


class LambdaPublicFunctionUrlRule:
    metadata = RuleMetadata(
        rule_id="CS-LAM-001",
        name="Lambda Function Exposes Unauthenticated Public URL",
        description="Detects AWS Lambda functions configured with a Function URL using AuthType='NONE'.",
        severity=Severity.HIGH,
        category=FindingCategory.SERVERLESS,
        resource_types=(ResourceType.LAMBDA_FUNCTION,),
        references=(
            ComplianceReference(
                framework="CWE",
                identifier="CWE-306",
                title="Missing Authentication for Critical Function",
            ),
        ),
    )

    def evaluate(self, ctx: AnalysisContextView) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for fn in ctx.by_type(ResourceType.LAMBDA_FUNCTION):
            auth_type = str(fn.attributes.get("function_url_auth_type", "")).upper()
            if auth_type == "NONE":
                matches.append(
                    RuleMatch(
                        resource_uid=fn.resource_uid,
                        title=f"Lambda function '{fn.name}' has a public unauthenticated Function URL",
                        reason="Lambda Function URL is configured with AuthType='NONE'.",
                        impact="Unauthenticated internet callers can invoke the function directly and abuse any permissions granted to its execution role.",
                        confidence=Confidence.CONFIRMED,
                        evidence={
                            "function_arn": fn.resource_uid,
                            "function_url": fn.attributes.get("function_url"),
                            "function_url_auth_type": "NONE",
                            "role_arn": fn.attributes.get("role_arn"),
                        },
                    )
                )
        return matches
