import pytest

from cloudsentinel.detection.engine import build_default_registry
from cloudsentinel.domain import (
    Confidence,
    DiscoveredResource,
    FindingCategory,
    FindingDraft,
    ResourceType,
    Severity,
)
from cloudsentinel.remediation.engine import DefaultRemediationEngine


@pytest.mark.unit
def test_remediation_engine_covers_all_builtin_rules_advisory_only() -> None:
    engine = DefaultRemediationEngine()
    registry = build_default_registry()

    for meta in registry.list_metadata():
        res = DiscoveredResource(
            resource_uid=f"arn:aws:example:us-east-1:111122223333:{meta.rule_id}",
            resource_type=meta.resource_types[0],
            name=f"test-{meta.rule_id.lower()}",
            region="us-east-1",
            account_id="111122223333",
        )
        draft = FindingDraft(
            rule_id=meta.rule_id,
            rule_name=meta.name,
            category=meta.category,
            severity=meta.severity,
            confidence=Confidence.CONFIRMED,
            resource_uid=res.resource_uid,
            title=meta.name,
            description=meta.description,
            impact="Test impact",
        )
        advice = engine.build_advice(draft, res)
        assert advice.advisory_only is True
        assert advice.aws_cli_command is not None
        assert advice.terraform_snippet is not None
        assert advice.expected_security_improvement
        assert advice.operational_impact


@pytest.mark.unit
@pytest.mark.security
def test_remediation_engine_safely_escapes_shell_and_hcl_injection() -> None:
    engine = DefaultRemediationEngine()
    hostile_name = 'bucket"; $(rm -rf /); ${env.SECRET}\nresource "evil" "x" {}'
    res = DiscoveredResource(
        resource_uid="arn:aws:s3:::hostile-bucket",
        resource_type=ResourceType.S3_BUCKET,
        name=hostile_name,
        region="us-east-1",
        account_id="111122223333",
    )
    draft = FindingDraft(
        rule_id="CS-S3-001",
        rule_name="Public S3",
        category=FindingCategory.STORAGE,
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        resource_uid=res.resource_uid,
        title="Public S3",
        description="Public",
        impact="Exposure",
    )
    advice = engine.build_advice(draft, res)
    assert advice.aws_cli_command is not None
    assert advice.terraform_snippet is not None

    # CLI argument must be single-quoted via shlex.quote and free of embedded newlines.
    cli_lines = advice.aws_cli_command.splitlines()
    assert len(cli_lines) == 2
    assert '\'bucket"; $(rm -rf /); ${env.SECRET}resource "evil" "x" {}\'' in cli_lines[1]

    # Terraform HCL must escape double quotes and ${ interpolation syntax.
    assert '\\"' in advice.terraform_snippet
    assert "$${env.SECRET}" in advice.terraform_snippet
    assert (
        'resource "aws_s3_bucket_public_access_block" "bucket_rm_rf_env_secret_resource_evil_x"'
        in advice.terraform_snippet
    )
