import pytest
from remediation_common import asff

BASE_FINDING = {
    "Id": "finding-1",
    "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
    "Title": "S3 bucket is publicly accessible",
    "Types": ["Software and Configuration Checks/S3/PublicAccess"],
    "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/S3.8",
    "Severity": {"Label": "HIGH"},
    "Workflow": {"Status": "NEW"},
    "RecordState": "ACTIVE",
    "AwsAccountId": "123456789012",
    "Region": "us-east-1",
    "Resources": [
        {
            "Id": "arn:aws:s3:::my-bucket",
            "Type": "AwsS3Bucket",
            "Tags": {"do-not-remediate": "true"},
        }
    ],
    "FirstObservedAt": "2026-09-20T00:00:00Z",
    "Description": "A bucket allows public access.",
}


def test_normalize_extracts_expected_fields():
    normalized = asff.normalize(BASE_FINDING)

    assert normalized["finding_id"] == "finding-1"
    assert normalized["type_prefix"] == "Software and Configuration Checks/S3/PublicAccess"
    assert normalized["severity_label"] == "HIGH"
    assert normalized["account_id"] == "123456789012"
    assert normalized["resource_arn"] == "arn:aws:s3:::my-bucket"
    assert normalized["resource_type"] == "AwsS3Bucket"
    assert normalized["resource_tags"] == {"do-not-remediate": "true"}


def test_normalize_falls_back_to_region_from_product_arn():
    finding = {**BASE_FINDING}
    del finding["Region"]
    normalized = asff.normalize(finding)
    assert normalized["region"] == "us-east-1"


def test_normalize_handles_no_resources():
    finding = {**BASE_FINDING, "Resources": []}
    normalized = asff.normalize(finding)
    assert normalized["resource_arn"] == ""
    assert normalized["resource_type"] == "Other"


def test_normalize_raises_on_missing_required_field():
    finding = {k: v for k, v in BASE_FINDING.items() if k != "AwsAccountId"}
    with pytest.raises(asff.MalformedFindingError):
        asff.normalize(finding)


@pytest.mark.parametrize(
    ("record_state", "workflow_status", "expected"),
    [
        ("ACTIVE", "NEW", True),
        ("ACTIVE", "NOTIFIED", True),
        ("ACTIVE", "RESOLVED", False),
        ("ACTIVE", "SUPPRESSED", False),
        ("ARCHIVED", "NEW", False),
    ],
)
def test_should_process(record_state, workflow_status, expected):
    normalized = {"record_state": record_state, "workflow_status": workflow_status}
    assert asff.should_process(normalized) is expected


@pytest.mark.parametrize(
    ("label", "threshold", "expected"),
    [
        ("HIGH", "MEDIUM", True),
        ("LOW", "MEDIUM", False),
        ("CRITICAL", None, True),
        ("INFORMATIONAL", "LOW", False),
        ("SOMETHING_UNKNOWN", "HIGH", True),  # fails open, see docstring
    ],
)
def test_meets_severity_threshold(label, threshold, expected):
    assert asff.meets_severity_threshold(label, threshold) is expected


def _access_key_finding(details):
    finding = dict(BASE_FINDING)
    finding["Resources"] = [{"Id": "AWS::IAM::AccessKey:ASIAEXAMPLE", "Type": "AwsIamAccessKey", "Details": {"AwsIamAccessKey": details}}]
    return finding


def test_normalize_reads_role_from_assumed_role_access_key():
    finding = _access_key_finding({"PrincipalType": "AssumedRole", "PrincipalName": "app-role"})

    assert asff.normalize(finding)["principal_role_name"] == "app-role"


def test_normalize_prefers_session_issuer_role_name():
    finding = _access_key_finding({
        "PrincipalType": "AssumedRole",
        "PrincipalName": "something-else",
        "SessionContext": {"SessionIssuer": {"Type": "Role", "UserName": "app-role"}},
    })

    assert asff.normalize(finding)["principal_role_name"] == "app-role"


def test_normalize_ignores_iam_user_access_keys():
    finding = _access_key_finding({"PrincipalType": "IAMUser", "PrincipalName": "alice"})

    assert asff.normalize(finding)["principal_role_name"] == ""


def test_normalize_has_no_role_for_other_resources():
    assert asff.normalize(BASE_FINDING)["principal_role_name"] == ""


def test_normalize_reads_user_from_a_key_listed_after_the_instance():
    # Shape of a real InstanceCredentialExfiltration finding in Security Hub.
    finding = _access_key_finding({"PrincipalType": "IAMUser", "PrincipalName": "alice"})
    finding["Resources"].insert(0, {"Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-1", "Type": "AwsEc2Instance"})

    normalized = asff.normalize(finding)

    assert normalized["resource_arn"] == "arn:aws:ec2:us-east-1:123456789012:instance/i-1"
    assert normalized["principal_user_name"] == "alice"
    assert normalized["principal_role_name"] == ""


def test_normalize_has_no_user_for_a_role_session():
    finding = _access_key_finding({"PrincipalType": "AssumedRole", "PrincipalName": "app-role"})

    assert asff.normalize(finding)["principal_user_name"] == ""


def test_normalize_reads_the_inspector_vulnerability_id():
    finding = {
        **BASE_FINDING,
        "Types": ["Software and Configuration Checks/Vulnerabilities/CVE"],
        "Vulnerabilities": [{"Id": "CVE-2026-109618", "ExploitAvailable": "YES"}],
    }
    assert asff.normalize(finding)["vulnerability_id"] == "CVE-2026-109618"


def test_normalize_has_no_vulnerability_id_without_vulnerabilities():
    assert asff.normalize(BASE_FINDING)["vulnerability_id"] == ""


def test_normalize_rejects_a_malformed_vulnerabilities_list():
    with pytest.raises(asff.MalformedFindingError):
        asff.normalize({**BASE_FINDING, "Vulnerabilities": ["CVE-2026-109618"]})


@pytest.mark.parametrize(
    ("resource_id", "expected"),
    [
        ("arn:aws-us-gov:ec2:us-gov-west-1:123456789012:i-0f1e", "arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-0f1e"),
        ("arn:aws:ec2:us-east-1:123456789012:instance/i-0f1e", "arn:aws:ec2:us-east-1:123456789012:instance/i-0f1e"),
        ("arn:aws:lambda:us-east-1:123456789012:function:i-0f1e", "arn:aws:lambda:us-east-1:123456789012:function:i-0f1e"),
    ],
)
def test_normalize_gives_inspector_instance_arns_the_canonical_form(resource_id, expected):
    finding = {**BASE_FINDING, "Resources": [{"Id": resource_id, "Type": "AwsEc2Instance"}]}
    assert asff.normalize(finding)["resource_arn"] == expected


def test_normalize_keeps_the_product_arn_for_approvers():
    assert asff.normalize(BASE_FINDING)["product_arn"] == BASE_FINDING["ProductArn"]


@pytest.mark.parametrize(
    ("product_arn", "product"),
    [
        ("arn:aws:securityhub:us-east-1::product/aws/guardduty", "aws/guardduty"),
        ("arn:aws-us-gov:securityhub:us-gov-west-1::product/aws/inspector", "aws/inspector"),
        ("arn:aws:securityhub:us-east-1:111111111111:product/111111111111/default", "111111111111/default"),
    ],
)
def test_normalize_names_the_importing_product(product_arn, product):
    assert asff.normalize({**BASE_FINDING, "ProductArn": product_arn})["product"] == product


def _retyped_guardduty_probe():
    # A genuine GuardDuty port probe after an account with
    # securityhub:BatchUpdateFindings rewrote its top-level Types/Severity.
    return {
        **BASE_FINDING,
        "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
        "Types": ["TTPs/Command and Control/Backdoor:EC2-C&CActivity.B"],
        "Severity": {"Label": "CRITICAL"},
        "FindingProviderFields": {
            "Types": ["TTPs/Discovery/Recon:EC2-PortProbeUnprotectedPort"],
            "Severity": {"Label": "LOW", "Original": "2"},
        },
    }


def test_provider_fields_win_over_rewritable_top_level_fields():
    normalized = asff.normalize(_retyped_guardduty_probe())

    assert normalized["type_prefix"] == "TTPs/Discovery/Recon:EC2-PortProbeUnprotectedPort"
    assert normalized["types"] == ["TTPs/Discovery/Recon:EC2-PortProbeUnprotectedPort"]
    assert normalized["severity_label"] == "LOW"


def test_retyped_finding_does_not_match_a_product_bound_rule():
    from remediation_common import policy

    rule = {
        "match_id": "isolate", "match_field": "type_prefix", "mode": "auto",
        "match_value": "TTPs/Command and Control/Backdoor:EC2", "product": "aws/guardduty",
        "action_document": "IsolateInstance",
    }
    default = {"match_id": "default", "mode": "ignore"}
    normalized = asff.normalize(_retyped_guardduty_probe())
    assert policy.select_policy([rule, default], normalized)["match_id"] == "default"


def test_top_level_fields_are_used_when_provider_fields_are_absent():
    normalized = asff.normalize({**BASE_FINDING, "FindingProviderFields": {"Confidence": 50}})

    assert normalized["type_prefix"] == "Software and Configuration Checks/S3/PublicAccess"
    assert normalized["severity_label"] == "HIGH"


def test_empty_provider_types_are_not_replaced_by_top_level_types():
    finding = {**BASE_FINDING, "FindingProviderFields": {"Types": []}}
    assert asff.normalize(finding)["type_prefix"] == ""


@pytest.mark.parametrize("provider", ["x", {"Types": "TTPs"}, {"Types": [1]}])
def test_malformed_provider_fields_are_rejected(provider):
    with pytest.raises(asff.MalformedFindingError):
        asff.normalize({**BASE_FINDING, "FindingProviderFields": provider})


MEMBER_INSTANCE = "arn:aws:ec2:us-east-1:222222222222:instance/i-0abc1234def567890"


def wiz_bridge_finding(**overrides):
    finding = {
        **BASE_FINDING,
        "ProductArn": "arn:aws:securityhub:us-east-1:111111111111:product/111111111111/default",
        "GeneratorId": "wiz/IIS CVE",
        "AwsAccountId": "111111111111",
        "Resources": [{"Type": "AwsEc2Instance", "Id": MEMBER_INSTANCE, "Region": "us-east-1"}],
        "Vulnerabilities": [{"Id": "CVE-2026-105519"}],
    }
    finding.update(overrides)
    return finding


HUB = "111111111111"


def test_hub_imported_wiz_bridge_finding_routes_to_the_instance_account():
    normalized = asff.normalize(wiz_bridge_finding(), HUB)

    assert normalized["account_id"] == "222222222222"
    assert normalized["rerouted_from_account_id"] == HUB
    assert normalized["resource_arn"] == MEMBER_INSTANCE
    assert normalized["vulnerability_id"] == "CVE-2026-105519"


def test_hub_instance_is_not_marked_rerouted():
    own = MEMBER_INSTANCE.replace("222222222222", HUB)
    normalized = asff.normalize(wiz_bridge_finding(Resources=[{"Type": "AwsEc2Instance", "Id": own}]), HUB)

    assert normalized["account_id"] == HUB
    assert "rerouted_from_account_id" not in normalized


def test_ec2_resource_without_id_is_malformed():
    from remediation_common import batch

    finding = wiz_bridge_finding(Resources=[{"Type": "AwsEc2Instance"}])
    with pytest.raises(asff.MalformedFindingError):
        asff.normalize(finding, HUB)
    result = batch.normalize_event({"id": "e", "detail": {"findings": [finding]}}, HUB)
    assert result[0]["guardrail_result"]["reason"] == "malformed_finding_or_empty_batch"


def test_without_a_hub_account_nothing_is_rerouted():
    assert asff.normalize(wiz_bridge_finding())["account_id"] == HUB


def test_member_imported_wiz_finding_cannot_target_another_member():
    member_import = wiz_bridge_finding(
        AwsAccountId="333333333333",
        ProductArn="arn:aws:securityhub:us-east-1:333333333333:product/333333333333/default",
    )

    assert asff.normalize(member_import, HUB)["account_id"] == "333333333333"


@pytest.mark.parametrize("resource_id", [7, None, ["arn"], {"a": 1}])
def test_non_string_resource_id_is_malformed(resource_id):
    with pytest.raises(asff.MalformedFindingError):
        asff.normalize({**BASE_FINDING, "Resources": [{"Type": "AwsEc2Instance", "Id": resource_id}]})


@pytest.mark.parametrize(
    "overrides",
    [
        {"ProductArn": "arn:aws:securityhub:us-east-1::product/aws/inspector"},
        {"ProductArn": "arn:aws:securityhub:us-east-1:333333333333:product/333333333333/default"},
        {"ProductArn": "arn:aws:securityhub:us-east-1:111111111111:product/111111111111/other"},
        {"GeneratorId": "inspector/cve"},
        {"Resources": [{"Type": "Other", "Id": MEMBER_INSTANCE}]},
        {"Resources": [{"Type": "AwsEc2Instance", "Id": MEMBER_INSTANCE.replace("arn:aws:", "arn:aws-us-gov:")}]},
        {"Resources": [{"Type": "AwsEc2Instance", "Id": MEMBER_INSTANCE.replace("us-east-1", "us-west-2")}]},
        {"Resources": [{"Type": "AwsEc2Instance", "Id": MEMBER_INSTANCE + "/x"}]},
        {"Resources": [{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:2222:instance/i-0abc1234def567890"}]},
        {"Region": "us-west-2"},
        {"Resources": [{"Type": "AwsEc2Instance", "Id": MEMBER_INSTANCE.replace("222222222222", "٢" * 12)}]},
        {"Resources": [{"Type": "AwsEc2Instance", "Id": MEMBER_INSTANCE.replace("i-0abc1234def567890", "i-0abc1234def5")}]},
    ],
)
def test_other_findings_keep_aws_account_id(overrides):
    assert asff.normalize(wiz_bridge_finding(**overrides), HUB)["account_id"] == HUB


def test_inspector_finding_keeps_aws_account_id():
    inspector = {
        **BASE_FINDING,
        "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/inspector",
        "GeneratorId": "AWSInspector",
        "AwsAccountId": "222222222222",
        "Resources": [{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:333333333333:i-0abc1234def567890"}],
    }
    assert asff.normalize(inspector, HUB)["account_id"] == "222222222222"
