"""Advisory remediation generator with safe CLI and Terraform HCL parameterization."""

import re
import shlex

from cloudsentinel.domain import DiscoveredResource, FindingDraft, RemediationAdvice

_SAFE_TF_IDENT_RE = re.compile(r"[^a-zA-Z0-9]+")


def _cli_quote(value: str) -> str:
    """Safely shell-quote an untrusted AWS identifier for advisory CLI snippets."""
    cleaned = value.replace("\r", "").replace("\n", "")
    return shlex.quote(cleaned)


def _hcl_quote(value: str) -> str:
    """Safely escape a value for double-quoted Terraform HCL strings."""
    cleaned = value.replace("\r", "").replace("\n", "")
    escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("${", "$${")
    return f'"{escaped}"'


def _tf_label(value: str) -> str:
    label = _SAFE_TF_IDENT_RE.sub("_", value).strip("_").lower()
    if not label or not label[0].isalpha():
        label = f"res_{label}"
    return label[:48]


class DefaultRemediationEngine:
    """Builds rule-mapped advisory AWS CLI and Terraform remediation guidance."""

    def build_advice(
        self,
        finding: FindingDraft,
        resource: DiscoveredResource,
    ) -> RemediationAdvice:
        rid = finding.rule_id
        name_cli = _cli_quote(resource.name)
        uid_cli = _cli_quote(resource.resource_uid)
        region_cli = _cli_quote(resource.region)
        name_hcl = _hcl_quote(resource.name)
        uid_hcl = _hcl_quote(resource.resource_uid)
        tf_id = _tf_label(resource.name)

        if rid == "CS-IAM-001":
            return RemediationAdvice(
                problem_summary=f"IAM policy {resource.name} grants full wildcard '*:*' administrative permissions.",
                recommended_action="Replace the wildcard policy with task-scoped least-privilege policies restricting both Action and Resource ARNs.",
                aws_cli_command=(
                    f"# Advisory only - review attached principals before modifying\n"
                    f"aws iam list-entities-for-policy --policy-arn {uid_cli}\n"
                    f"aws iam create-policy-version --policy-arn {uid_cli} "
                    f"--policy-document file://least-privilege-policy.json --set-as-default"
                ),
                terraform_snippet=(
                    f'resource "aws_iam_policy" "{tf_id}" {{\n'
                    f"  name = {name_hcl}\n"
                    f"  policy = jsonencode({{\n"
                    f'    Version = "2012-10-17"\n'
                    f"    Statement = [{{\n"
                    f'      Effect   = "Allow"\n'
                    f'      Action   = ["s3:GetObject"] # Scope strictly to required actions\n'
                    f'      Resource = ["arn:aws:s3:::your-scoped-bucket/prefix/*"]\n'
                    f"    }}]\n"
                    f"  }})\n"
                    f"}}"
                ),
                expected_security_improvement="Eliminates full account takeover blast radius if any principal using this policy is compromised.",
                operational_impact="High: workloads relying on undocumented permissions will receive AccessDenied until missing required actions are explicitly enumerated via IAM Access Analyzer.",
                advisory_only=True,
            )

        if rid == "CS-IAM-002":
            return RemediationAdvice(
                problem_summary=f"IAM policy {resource.name} grants broad service wildcard permissions on Resource '*'.",
                recommended_action="Enumerate only the exact service actions needed and constrain Resource ARNs to specific buckets, tables, or prefixes.",
                aws_cli_command=(
                    f"# Advisory only - audit actual API usage in CloudTrail / IAM Access Analyzer first\n"
                    f"aws iam get-policy-version --policy-arn {uid_cli} --version-id v1\n"
                    f"aws iam create-policy-version --policy-arn {uid_cli} "
                    f"--policy-document file://scoped-policy.json --set-as-default"
                ),
                terraform_snippet=(
                    f'resource "aws_iam_policy" "{tf_id}" {{\n'
                    f"  name = {name_hcl}\n"
                    f"  policy = jsonencode({{\n"
                    f'    Version = "2012-10-17"\n'
                    f"    Statement = [{{\n"
                    f'      Effect   = "Allow"\n'
                    f'      Action   = ["s3:GetObject", "s3:ListBucket"]\n'
                    f'      Resource = ["arn:aws:s3:::app-data-bucket", "arn:aws:s3:::app-data-bucket/*"]\n'
                    f"    }}]\n"
                    f"  }})\n"
                    f"}}"
                ),
                expected_security_improvement="Prevents lateral data exfiltration across unrelated buckets or databases in the account.",
                operational_impact="Medium: verify CloudTrail access logs before removing wildcard actions to avoid disrupting legitimate jobs.",
                advisory_only=True,
            )

        if rid == "CS-IAM-003":
            return RemediationAdvice(
                problem_summary=f"IAM policy {resource.name} permits action combinations that enable privilege escalation.",
                recommended_action="Remove policy-mutation actions (AttachRolePolicy, PutRolePolicy, CreatePolicyVersion) from workload policies, or scope iam:PassRole to an explicit role ARN and add an IAM permissions boundary.",
                aws_cli_command=(
                    f"# Advisory only - inspect entities holding this escalation-capable policy\n"
                    f"aws iam list-entities-for-policy --policy-arn {uid_cli}\n"
                    f"aws iam create-policy-version --policy-arn {uid_cli} "
                    f"--policy-document file://no-privesc-policy.json --set-as-default"
                ),
                terraform_snippet=(
                    f'resource "aws_iam_policy" "{tf_id}" {{\n'
                    f"  name = {name_hcl}\n"
                    f"  policy = jsonencode({{\n"
                    f'    Version = "2012-10-17"\n'
                    f"    Statement = [{{\n"
                    f'      Effect    = "Allow"\n'
                    f'      Action    = ["iam:PassRole"]\n'
                    f'      Resource  = ["arn:aws:iam::111122223333:role/explicit-least-priv-role"]\n'
                    f'      Condition = {{ StringEquals = {{ "iam:PassedToService" = "ec2.amazonaws.com" }} }}\n'
                    f"    }}]\n"
                    f"  }})\n"
                    f"}}"
                ),
                expected_security_improvement="Breaks privilege-escalation attack paths to account administrator.",
                operational_impact="Medium: automation deploying IAM roles should run through a dedicated CI/CD pipeline with a permissions boundary.",
                advisory_only=True,
            )

        if rid == "CS-IAM-004":
            return RemediationAdvice(
                problem_summary=f"IAM role {resource.name} has an overly permissive or unguarded cross-account trust policy.",
                recommended_action="Restrict Principal to specific external role ARNs and require a unique sts:ExternalId or aws:PrincipalOrgID condition.",
                aws_cli_command=(
                    f"# Advisory only - update trust policy with explicit ExternalId condition\n"
                    f"aws iam update-assume-role-policy --role-name {name_cli} "
                    f"--policy-document file://hardened-trust-policy.json"
                ),
                terraform_snippet=(
                    f'resource "aws_iam_role" "{tf_id}" {{\n'
                    f"  name = {name_hcl}\n"
                    f"  assume_role_policy = jsonencode({{\n"
                    f'    Version = "2012-10-17"\n'
                    f"    Statement = [{{\n"
                    f'      Effect    = "Allow"\n'
                    f'      Principal = {{ AWS = "arn:aws:iam::999988887777:role/approved-caller" }}\n'
                    f'      Action    = "sts:AssumeRole"\n'
                    f'      Condition = {{ StringEquals = {{ "sts:ExternalId" = var.external_id }} }}\n'
                    f"    }}]\n"
                    f"  }})\n"
                    f"}}"
                ),
                expected_security_improvement="Prevents unauthorized external accounts and confused-deputy attacks from assuming the role.",
                operational_impact="Medium: coordinate the ExternalId value with the trusted partner before applying.",
                advisory_only=True,
            )

        if rid == "CS-IAM-005":
            return RemediationAdvice(
                problem_summary=f"IAM user {resource.name} retains active long-lived access keys unused for 90+ days.",
                recommended_action="Deactivate stale access keys, migrate workloads to short-lived IAM roles / OIDC federation, and delete unused keys after a soak period.",
                aws_cli_command=(
                    f"# Advisory only - list and deactivate unused access keys\n"
                    f"aws iam list-access-keys --user-name {name_cli}\n"
                    f"aws iam update-access-key --user-name {name_cli} --access-key-id <ACCESS_KEY_ID> --status Inactive"
                ),
                terraform_snippet=(
                    f"# Prefer IAM roles / OIDC federation over static aws_iam_access_key resources.\n"
                    f"# Remove stale aws_iam_access_key blocks for user {name_hcl}."
                ),
                expected_security_improvement="Eliminates dormant static credentials that could be compromised without triggering active usage alerts.",
                operational_impact="Low: deactivate first and monitor for 14 days before deleting in case an infrequent quarterly job uses the key.",
                advisory_only=True,
            )

        if rid == "CS-IAM-006":
            return RemediationAdvice(
                problem_summary=f"IAM console user {resource.name} has password login enabled without MFA.",
                recommended_action="Enforce virtual or hardware MFA for all console users, or migrate interactive logins to AWS IAM Identity Center (SSO).",
                aws_cli_command=(
                    f"# Advisory only - inspect MFA devices for user\n"
                    f"aws iam list-mfa-devices --user-name {name_cli}"
                ),
                terraform_snippet=(
                    f"# Attach an EnforceMFA IAM policy denying API/console actions when aws:MultiFactorAuthPresent is false\n"
                    f"# for user {name_hcl}."
                ),
                expected_security_improvement="Prevents account takeover from phished or credential-stuffed console passwords.",
                operational_impact="Low: requires one-time MFA enrollment by the user.",
                advisory_only=True,
            )

        if rid == "CS-NET-001":
            return RemediationAdvice(
                problem_summary=f"EC2 instance {resource.name} ({resource.resource_uid}) is directly reachable from the public internet.",
                recommended_action="Move the instance into a private subnet, place an Application Load Balancer or AWS SSM Session Manager in front, and restrict security group ingress.",
                aws_cli_command=(
                    f"# Advisory only - inspect attached security groups and public IP associations\n"
                    f"aws ec2 describe-instances --region {region_cli} --instance-ids {uid_cli}\n"
                    f"# Prefer migrating workload to a private subnet and connecting via AWS SSM Session Manager"
                ),
                terraform_snippet=(
                    f'resource "aws_instance" "{tf_id}" {{\n'
                    f"  # Place in a private subnet with associate_public_ip_address = false\n"
                    f"  subnet_id                   = aws_subnet.private.id\n"
                    f"  associate_public_ip_address = false\n"
                    f"  metadata_options {{\n"
                    f'    http_tokens = "required"\n'
                    f"  }}\n"
                    f"}}"
                ),
                expected_security_improvement="Removes direct internet attack surface and eliminates entry points to downstream IAM/data attack paths.",
                operational_impact="High: requires load balancer routing or VPN/SSM bastion setup before removing direct public IP access.",
                advisory_only=True,
            )

        if rid in {"CS-NET-002", "CS-NET-003", "CS-NET-004"}:
            return RemediationAdvice(
                problem_summary=f"Security group {resource.name} ({resource.resource_uid}) allows unrestricted 0.0.0.0/0 or ::/0 ingress.",
                recommended_action="Revoke unrestricted 0.0.0.0/0 rules and restrict ingress to specific source security groups or corporate/VPN CIDR ranges.",
                aws_cli_command=(
                    f"# Advisory only - inspect and revoke overly permissive ingress rule\n"
                    f"aws ec2 describe-security-groups --region {region_cli} --group-ids {uid_cli}\n"
                    f"aws ec2 revoke-security-group-ingress --region {region_cli} --group-id {uid_cli} "
                    f"--protocol tcp --port 22 --cidr 0.0.0.0/0"
                ),
                terraform_snippet=(
                    f'resource "aws_vpc_security_group_ingress_rule" "{tf_id}_scoped" {{\n'
                    f"  security_group_id            = {uid_hcl}\n"
                    f'  ip_protocol                  = "tcp"\n'
                    f"  from_port                    = 443\n"
                    f"  to_port                      = 443\n"
                    f"  referenced_security_group_id = aws_security_group.app_tier.id\n"
                    f"}}"
                ),
                expected_security_improvement="Blocks internet scanning, brute-force attacks, and unauthorized lateral access.",
                operational_impact="Medium: verify legitimate source IPs/security groups before revoking rules so administrative or client traffic is not dropped.",
                advisory_only=True,
            )

        if rid == "CS-NET-005":
            return RemediationAdvice(
                problem_summary=f"VPC {resource.name} ({resource.resource_uid}) does not have VPC Flow Logs enabled.",
                recommended_action="Enable VPC Flow Logs delivering accepted and rejected traffic metadata to CloudWatch Logs or a secured S3 bucket.",
                aws_cli_command=(
                    f"# Advisory only - enable VPC Flow Logs\n"
                    f"aws ec2 create-flow-logs --region {region_cli} --resource-type VPC "
                    f"--resource-ids {uid_cli} --traffic-type ALL --log-destination-type cloud-watch-logs "
                    f"--log-group-name /aws/vpc/flow-logs --deliver-logs-permission-arn <FLOW_LOGS_ROLE_ARN>"
                ),
                terraform_snippet=(
                    f'resource "aws_flow_log" "{tf_id}" {{\n'
                    f"  vpc_id          = {uid_hcl}\n"
                    f'  traffic_type    = "ALL"\n'
                    f'  log_destination_type = "cloud-watch-logs"\n'
                    f"  log_destination = aws_cloudwatch_log_group.vpc_flow_logs.arn\n"
                    f"  iam_role_arn    = aws_iam_role.vpc_flow_logs.arn\n"
                    f"}}"
                ),
                expected_security_improvement="Provides network telemetry required to detect reconnaissance and investigate security incidents.",
                operational_impact="Low: minor CloudWatch Logs / S3 ingestion cost; zero runtime disruption.",
                advisory_only=True,
            )

        if rid == "CS-S3-001":
            return RemediationAdvice(
                problem_summary=f"S3 bucket {resource.name} allows public access or lacks Block Public Access guardrails.",
                recommended_action="Enable all four S3 Block Public Access settings and remove wildcard Principal:'*' statements from the bucket policy.",
                aws_cli_command=(
                    f"# Advisory only - enable all Block Public Access settings\n"
                    f"aws s3api put-public-access-block --bucket {name_cli} "
                    f"--public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,"
                    f"BlockPublicPolicy=true,RestrictPublicBuckets=true"
                ),
                terraform_snippet=(
                    f'resource "aws_s3_bucket_public_access_block" "{tf_id}" {{\n'
                    f"  bucket                  = {name_hcl}\n"
                    f"  block_public_acls       = true\n"
                    f"  ignore_public_acls      = true\n"
                    f"  block_public_policy     = true\n"
                    f"  restrict_public_buckets = true\n"
                    f"}}"
                ),
                expected_security_improvement="Immediately prevents unauthenticated public downloads or uploads to the S3 bucket.",
                operational_impact="Medium: if static public web assets are intentionally served, front the private bucket with Amazon CloudFront using Origin Access Control (OAC).",
                advisory_only=True,
            )

        if rid == "CS-S3-002":
            return RemediationAdvice(
                problem_summary=f"S3 bucket {resource.name} has default server-side encryption disabled.",
                recommended_action="Enable default SSE-KMS (or AES256) bucket encryption and enforce encryption in transit via a TLS-only bucket policy.",
                aws_cli_command=(
                    f"# Advisory only - enable default KMS encryption on bucket\n"
                    f"aws s3api put-bucket-encryption --bucket {name_cli} "
                    f"--server-side-encryption-configuration "
                    f'\'{{"Rules":[{{"ApplyServerSideEncryptionByDefault":{{"SSEAlgorithm":"aws:kms"}}}}]}}\''
                ),
                terraform_snippet=(
                    f'resource "aws_s3_bucket_server_side_encryption_configuration" "{tf_id}" {{\n'
                    f"  bucket = {name_hcl}\n"
                    f"  rule {{\n"
                    f"    apply_server_side_encryption_by_default {{\n"
                    f'      sse_algorithm = "aws:kms"\n'
                    f"    }}\n"
                    f"  }}\n"
                    f"}}"
                ),
                expected_security_improvement="Ensures all newly written objects are encrypted at rest with auditable key usage.",
                operational_impact="Low: existing objects remain readable; callers using SSE-KMS need kms:Decrypt / kms:GenerateDataKey permissions.",
                advisory_only=True,
            )

        if rid == "CS-S3-003":
            return RemediationAdvice(
                problem_summary=f"Sensitive S3 bucket {resource.name} has object versioning disabled.",
                recommended_action="Enable S3 bucket versioning (and lifecycle rules for noncurrent versions) to protect against accidental deletion or ransomware.",
                aws_cli_command=(
                    f"# Advisory only - enable S3 versioning\n"
                    f"aws s3api put-bucket-versioning --bucket {name_cli} --versioning-configuration Status=Enabled"
                ),
                terraform_snippet=(
                    f'resource "aws_s3_bucket_versioning" "{tf_id}" {{\n'
                    f"  bucket = {name_hcl}\n"
                    f"  versioning_configuration {{\n"
                    f'    status = "Enabled"\n'
                    f"  }}\n"
                    f"}}"
                ),
                expected_security_improvement="Enables point-in-time recovery of overwritten or deleted sensitive objects.",
                operational_impact="Low: storage costs increase slightly for retained object versions; add lifecycle expiration rules as needed.",
                advisory_only=True,
            )

        if rid == "CS-RDS-001":
            return RemediationAdvice(
                problem_summary=f"RDS instance {resource.name} is configured as PubliclyAccessible.",
                recommended_action="Disable PubliclyAccessible, place the DB subnet group exclusively in private subnets, and restrict security groups to application tier SGs.",
                aws_cli_command=(
                    f"# Advisory only - disable public accessibility on RDS instance\n"
                    f"aws rds modify-db-instance --region {region_cli} "
                    f"--db-instance-identifier {name_cli} --no-publicly-accessible --apply-immediately"
                ),
                terraform_snippet=(
                    f'resource "aws_db_instance" "{tf_id}" {{\n'
                    f"  identifier          = {name_hcl}\n"
                    f"  publicly_accessible = false\n"
                    f"  vpc_security_group_ids = [aws_security_group.db_private.id]\n"
                    f"}}"
                ),
                expected_security_improvement="Eliminates direct internet exposure of the database endpoint.",
                operational_impact="High: external clients connecting over the public internet will lose access; route via VPN, PrivateLink, or private app subnets.",
                advisory_only=True,
            )

        if rid == "CS-RDS-002":
            return RemediationAdvice(
                problem_summary=f"RDS instance {resource.name} does not have storage encryption enabled.",
                recommended_action="Take an encrypted copy of a DB snapshot and restore to a new encrypted RDS instance, then cut over application endpoints.",
                aws_cli_command=(
                    f"# Advisory only - RDS storage encryption requires snapshot copy with --kms-key-id\n"
                    f"aws rds create-db-snapshot --region {region_cli} --db-instance-identifier {name_cli} "
                    f"--db-snapshot-identifier {name_cli}-pre-encrypt"
                ),
                terraform_snippet=(
                    f'resource "aws_db_instance" "{tf_id}" {{\n'
                    f"  identifier        = {name_hcl}\n"
                    f"  storage_encrypted = true\n"
                    f"}}"
                ),
                expected_security_improvement="Protects database files, automated backups, and snapshots at rest with KMS encryption.",
                operational_impact="High: enabling encryption on an existing unencrypted RDS instance requires a planned maintenance window and endpoint cutover.",
                advisory_only=True,
            )

        if rid == "CS-RDS-003":
            return RemediationAdvice(
                problem_summary=f"Sensitive RDS instance {resource.name} has deletion protection disabled.",
                recommended_action="Enable deletion protection so the database cannot be accidentally or maliciously terminated without explicit override.",
                aws_cli_command=(
                    f"# Advisory only - enable RDS deletion protection\n"
                    f"aws rds modify-db-instance --region {region_cli} "
                    f"--db-instance-identifier {name_cli} --deletion-protection --apply-immediately"
                ),
                terraform_snippet=(
                    f'resource "aws_db_instance" "{tf_id}" {{\n'
                    f"  identifier          = {name_hcl}\n"
                    f"  deletion_protection = true\n"
                    f"}}"
                ),
                expected_security_improvement="Adds a safety lock against accidental or unauthorized DB deletion.",
                operational_impact="Low: zero runtime impact; must be explicitly disabled before intentional decommissioning.",
                advisory_only=True,
            )

        if rid == "CS-EBS-001":
            return RemediationAdvice(
                problem_summary=f"EBS volume {resource.resource_uid} is unencrypted.",
                recommended_action="Enable account-wide EBS default encryption and migrate the volume by creating an encrypted snapshot and replacing the attached volume.",
                aws_cli_command=(
                    f"# Advisory only - enable EBS encryption by default in this region\n"
                    f"aws ec2 enable-ebs-encryption-by-default --region {region_cli}\n"
                    f"# Migrate existing volume {uid_cli} via encrypted snapshot copy"
                ),
                terraform_snippet=(
                    f'resource "aws_ebs_encryption_by_default" "default" {{\n'
                    f"  enabled = true\n"
                    f"}}\n\n"
                    f'resource "aws_ebs_volume" "{tf_id}" {{\n'
                    f"  encrypted = true\n"
                    f"}}"
                ),
                expected_security_improvement="Ensures block storage volumes and downstream snapshots are encrypted at rest.",
                operational_impact="Medium: replacing an attached root or data volume requires stopping the EC2 instance briefly.",
                advisory_only=True,
            )

        if rid == "CS-EC2-001":
            return RemediationAdvice(
                problem_summary=f"EC2 instance {resource.name} ({resource.resource_uid}) permits IMDSv1 (http_tokens != required).",
                recommended_action="Enforce IMDSv2 (HttpTokens=required) with hop limit 1 to mitigate SSRF-based IAM credential theft.",
                aws_cli_command=(
                    f"# Advisory only - enforce IMDSv2 on EC2 instance\n"
                    f"aws ec2 modify-instance-metadata-options --region {region_cli} "
                    f"--instance-id {uid_cli} --http-tokens required --http-put-response-hop-limit 1"
                ),
                terraform_snippet=(
                    f'resource "aws_instance" "{tf_id}" {{\n'
                    f"  metadata_options {{\n"
                    f'    http_endpoint               = "enabled"\n'
                    f'    http_tokens                 = "required"\n'
                    f"    http_put_response_hop_limit = 1\n"
                    f"  }}\n"
                    f"}}"
                ),
                expected_security_improvement="Blocks trivial SSRF extraction of attached IAM role credentials from 169.254.169.254.",
                operational_impact="Low: confirm legacy AWS SDKs on the host support IMDSv2 before enforcing.",
                advisory_only=True,
            )

        if rid == "CS-LAM-001":
            return RemediationAdvice(
                problem_summary=f"Lambda function {resource.name} exposes an unauthenticated public Function URL (AuthType=NONE).",
                recommended_action="Change Function URL AuthType to AWS_IAM (or place behind Amazon API Gateway with JWT/Cognito authorization) and scope down the execution role.",
                aws_cli_command=(
                    f"# Advisory only - require IAM authentication on Lambda Function URL\n"
                    f"aws lambda update-function-url-config --region {region_cli} "
                    f"--function-name {name_cli} --auth-type AWS_IAM"
                ),
                terraform_snippet=(
                    f'resource "aws_lambda_function_url" "{tf_id}" {{\n'
                    f"  function_name      = {name_hcl}\n"
                    f'  authorization_type = "AWS_IAM"\n'
                    f"}}"
                ),
                expected_security_improvement="Prevents anonymous internet invocation of the Lambda function and abuse of its IAM execution role.",
                operational_impact="High: unauthenticated HTTP clients will receive 403 Forbidden until signed with SigV4 or migrated to an authenticated API Gateway.",
                advisory_only=True,
            )

        return RemediationAdvice(
            problem_summary=finding.title,
            recommended_action="Review the finding evidence and tighten the resource's AWS configuration following least-privilege principles.",
            aws_cli_command=None,
            terraform_snippet=None,
            expected_security_improvement="Reduces misconfiguration exposure on the affected resource.",
            operational_impact="Review dependent workloads in staging before modifying production resources.",
            advisory_only=True,
        )
