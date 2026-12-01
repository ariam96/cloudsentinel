import pytest

from cloudsentinel.detection.iam_analyzer import (
    analyze_trust_policy,
    detect_privilege_escalation,
    evaluate_policy_documents,
    find_broad_service_wildcard_statements,
    find_full_wildcard_statements,
)


@pytest.mark.unit
def test_explicit_deny_overrides_wildcard_allow() -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowAllS3", "Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            {
                "Sid": "DenyPiiBucket",
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "arn:aws:s3:::prod-pii*",
            },
        ],
    }

    pii_decision = evaluate_policy_documents(
        [("pol-1", policy)],
        action="s3:GetObject",
        resource_arn="arn:aws:s3:::prod-pii/customers.csv",
    )
    assert not pii_decision.allowed
    assert pii_decision.explicit_deny

    other_decision = evaluate_policy_documents(
        [("pol-1", policy)],
        action="s3:GetObject",
        resource_arn="arn:aws:s3:::public-assets/logo.png",
    )
    assert other_decision.allowed
    assert not other_decision.explicit_deny
    assert not other_decision.conditional


@pytest.mark.unit
def test_conditional_allow_and_notaction_evaluation() -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ConditionalRead",
                "Effect": "Allow",
                "NotAction": ["iam:*"],
                "Resource": "*",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            }
        ],
    }

    s3_res = evaluate_policy_documents(
        [("pol-cond", policy)],
        action="s3:GetObject",
        resource_arn="arn:aws:s3:::bucket/file",
    )
    assert s3_res.allowed
    assert s3_res.conditional
    assert len(s3_res.caveats) == 1

    iam_res = evaluate_policy_documents(
        [("pol-cond", policy)],
        action="iam:AttachRolePolicy",
        resource_arn="*",
    )
    assert not iam_res.allowed


@pytest.mark.unit
def test_wildcard_and_privilege_escalation_detection() -> None:
    admin_doc = {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    assert len(find_full_wildcard_statements(admin_doc)) == 1
    assert find_broad_service_wildcard_statements(admin_doc) == []

    passrole_ec2_doc = {
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}
        ]
    }
    hits = detect_privilege_escalation([("pol-privesc", passrole_ec2_doc)])
    assert [h.pattern.name for h in hits] == ["passrole_ec2_run_instances"]

    # Explicit Deny neutralizes the escalation path.
    denied_doc = {
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"},
            {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"},
        ]
    }
    assert detect_privilege_escalation([("pol-denied", denied_doc)]) == []


@pytest.mark.unit
def test_trust_policy_detects_public_and_cross_account_risks() -> None:
    public_trust = {
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]
    }
    issues = analyze_trust_policy(public_trust, account_id="111122223333")
    assert len(issues) == 1
    assert issues[0].kind == "public_principal"

    cross_no_ext = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                "Action": "sts:AssumeRole",
            }
        ]
    }
    issues = analyze_trust_policy(cross_no_ext, account_id="111122223333")
    assert len(issues) == 1
    assert issues[0].kind == "cross_account_no_external_id"
    assert issues[0].external_account_id == "999988887777"

    cross_with_ext = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": "vendor-secret-id"}},
            }
        ]
    }
    assert analyze_trust_policy(cross_with_ext, account_id="111122223333") == []

    same_account = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                "Action": "sts:AssumeRole",
            }
        ]
    }
    assert analyze_trust_policy(same_account, account_id="111122223333") == []
