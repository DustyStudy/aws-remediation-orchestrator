import base64
import json
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

LAMBDA = "terraform/modules/wiz-finding-bridge/lambda/wiz_webhook_bridge.py"
SECRET = "s3cr3t-token-value"


@pytest.fixture
def make_fn(load_module):
    def _make(**env):
        module = load_module(
            LAMBDA,
            SNS_TOPIC_ARN="arn:aws:sns:us-east-1:123456789012:alerts",
            WEBHOOK_SECRET_ARN="arn:aws:secretsmanager:us-east-1:123456789012:secret:wiz",
            **{"ACCOUNT_ID": "123456789012", "AWS_REGION": "us-east-1", **env},
        )
        module.secretsmanager = MagicMock()
        module.secretsmanager.get_secret_value.return_value = {"SecretString": SECRET}
        module.sns = MagicMock()
        module.securityhub = MagicMock()
        module.securityhub.batch_import_findings.return_value = {"FailedCount": 0}
        return module

    return _make


@pytest.fixture
def fn(make_fn):
    return make_fn()


def _event(payload, token=SECRET, b64=False):
    body = payload if isinstance(payload, str) else json.dumps(payload)
    if b64:
        body = base64.b64encode(body.encode()).decode()
    return {"pathParameters": {"secretToken": token}, "body": body, "isBase64Encoded": b64}


def test_wrong_token_is_rejected(fn):
    response = fn.lambda_handler(_event({"severity": "CRITICAL"}, token="guess"), None)

    assert response["statusCode"] == 401
    fn.sns.publish.assert_not_called()


def test_non_ascii_token_is_a_clean_401_not_a_crash(fn):
    response = fn.lambda_handler(_event({"severity": "CRITICAL"}, token="é" * 10), None)

    assert response["statusCode"] == 401


def test_unreadable_secret_rejects_every_delivery(fn):
    fn.secretsmanager.get_secret_value.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "GetSecretValue")

    assert fn.lambda_handler(_event({"severity": "CRITICAL"}), None)["statusCode"] == 401


def test_secret_is_cached_between_deliveries(fn):
    fn.lambda_handler(_event({"severity": "HIGH"}), None)
    fn.lambda_handler(_event({"severity": "HIGH"}), None)

    assert fn.secretsmanager.get_secret_value.call_count == 1


def test_high_finding_is_published(fn):
    fn.lambda_handler(_event({"severity": "HIGH", "title": "Public bucket", "primaryResource": {"id": "b1"}}), None)

    kwargs = fn.sns.publish.call_args.kwargs
    assert kwargs["Subject"] == "Wiz finding: Public bucket"
    assert '"id": "b1"' in kwargs["Message"]


def test_finding_below_threshold_is_dropped(fn):
    response = fn.lambda_handler(_event({"severity": "LOW", "title": "Minor"}), None)

    assert "below MIN_SEVERITY" in response["body"]
    fn.sns.publish.assert_not_called()


def test_unresolved_severity_fails_open(fn):
    fn.lambda_handler(_event({"title": "No severity field"}), None)

    assert "unresolved - check SEVERITY_FIELD_PATH" in fn.sns.publish.call_args.kwargs["Message"]


def test_nested_field_paths(make_fn):
    fn = make_fn(SEVERITY_FIELD_PATH="issue.severity", TITLE_FIELD_PATH="issue.rule.name")

    fn.lambda_handler(_event({"issue": {"severity": "critical", "rule": {"name": "Admin role"}}}), None)

    assert fn.sns.publish.call_args.kwargs["Subject"] == "Wiz finding: Admin role"


def test_subject_is_sanitized_for_sns(fn):
    fn.lambda_handler(_event({"severity": "HIGH", "title": "Line one\nLine two – café" * 5}), None)

    subject = fn.sns.publish.call_args.kwargs["Subject"]
    assert all(0x20 <= ord(ch) <= 0x7E for ch in subject)
    assert len(subject) <= 100


def _imported(fn):
    return fn.securityhub.batch_import_findings.call_args.kwargs["Findings"][0]


def test_finding_is_imported_as_asff(make_fn):
    fn = make_fn(RESOURCE_ID_FIELD_PATH="primaryResource.arn")

    fn.lambda_handler(
        _event({
            "id": "issue-1",
            "severity": "HIGH",
            "title": "Open SSH",
            "primaryResource": {"arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-1"},
        }),
        None,
    )

    finding = _imported(fn)
    assert finding["Id"] == "wiz/issue-1"
    assert finding["GeneratorId"] == "wiz/Open SSH"
    assert finding["ProductArn"] == "arn:aws:securityhub:us-east-1:123456789012:product/123456789012/default"
    assert finding["AwsAccountId"] == "123456789012"
    assert finding["Severity"] == {"Label": "HIGH"}
    assert finding["Resources"] == [{"Type": "Other", "Id": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-1"}]
    assert "Imported into Security Hub as: wiz/issue-1" in fn.sns.publish.call_args.kwargs["Message"]


def test_unresolved_fields_get_placeholders(fn):
    fn.lambda_handler(_event({"title": "No id, no severity"}), None)

    finding = _imported(fn)
    assert finding["Resources"][0]["Id"] == "wiz-unresolved-resource"
    assert finding["Severity"] == {"Label": "INFORMATIONAL"}
    assert len(finding["Id"]) == len("wiz/") + 64


def test_same_payload_gets_the_same_fallback_id(fn):
    fn.lambda_handler(_event({"title": "Repeat"}), None)
    first = _imported(fn)["Id"]
    fn.lambda_handler(_event({"title": "Repeat"}), None)

    assert _imported(fn)["Id"] == first


def test_below_threshold_is_not_imported(fn):
    fn.lambda_handler(_event({"severity": "LOW", "title": "Minor"}), None)

    fn.securityhub.batch_import_findings.assert_not_called()


def test_rejected_import_still_notifies(fn):
    fn.securityhub.batch_import_findings.return_value = {"FailedCount": 1, "FailedFindings": [{"ErrorCode": "x"}]}

    response = fn.lambda_handler(_event({"severity": "HIGH", "title": "Rejected"}), None)

    assert response["statusCode"] == 200
    assert "Security Hub import FAILED" in fn.sns.publish.call_args.kwargs["Message"]


def test_import_error_still_notifies(fn):
    fn.securityhub.batch_import_findings.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "BatchImportFindings")

    fn.lambda_handler(_event({"severity": "HIGH", "title": "Denied"}), None)

    assert "Security Hub import FAILED" in fn.sns.publish.call_args.kwargs["Message"]


def test_base64_body_is_decoded(fn):
    fn.lambda_handler(_event({"severity": "CRITICAL", "title": "Encoded"}, b64=True), None)

    assert fn.sns.publish.call_args.kwargs["Subject"] == "Wiz finding: Encoded"


def test_invalid_json_is_acknowledged_without_retry(fn):
    response = fn.lambda_handler(_event("not json"), None)

    assert response["statusCode"] == 200
    fn.sns.publish.assert_not_called()


INSTANCE_ARN = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc1234def567890"


def _cve_finding(make_fn, payload, **env):
    env = {"EC2_TARGET_ACCOUNT_IDS": "123456789012,210987654321", **env}
    fn = make_fn(RESOURCE_ID_FIELD_PATH="resource.id", **env)
    fn.lambda_handler(_event({"severity": "HIGH", "title": "IIS CVE", **payload}), None)
    return _imported(fn)


def test_cve_path_adds_vulnerabilities(make_fn):
    finding = _cve_finding(make_fn, {"cve": "CVE-2026-105519"}, VULNERABILITY_ID_FIELD_PATH="cve")

    assert finding["Vulnerabilities"] == [{"Id": "CVE-2026-105519"}]


@pytest.mark.parametrize(
    "cve", ["CVE-26-1", "not a cve", "CVE-2026-105519 extra", ["CVE-2026-105519"], 7, "CVE-٢٠٢٦-105519"]
)
def test_invalid_cve_is_dropped(make_fn, cve):
    finding = _cve_finding(make_fn, {"cve": cve}, VULNERABILITY_ID_FIELD_PATH="cve")

    assert "Vulnerabilities" not in finding


def test_instance_arn_passes_through(make_fn):
    finding = _cve_finding(make_fn, {"resource": {"id": INSTANCE_ARN}})

    assert finding["Resources"] == [{"Type": "AwsEc2Instance", "Id": INSTANCE_ARN, "Region": "us-east-1"}]


def test_member_account_instance_keeps_caller_account(make_fn):
    member_arn = "arn:aws:ec2:us-east-1:210987654321:instance/i-0abc1234def567890"
    finding = _cve_finding(make_fn, {"resource": {"id": member_arn}})

    assert finding["Resources"][0] == {"Type": "AwsEc2Instance", "Id": member_arn, "Region": "us-east-1"}
    assert finding["AwsAccountId"] == "123456789012"


@pytest.mark.parametrize(("partition", "region"), [("aws", "us-east-1"), ("aws-us-gov", "us-gov-west-1")])
def test_instance_id_builds_arn_with_partition(make_fn, partition, region):
    finding = _cve_finding(
        make_fn,
        {"resource": {"id": "i-0abc1234def567890", "region": region, "account": "123456789012"}},
        AWS_PARTITION=partition,
        AWS_REGION=region,
        RESOURCE_REGION_FIELD_PATH="resource.region",
        RESOURCE_ACCOUNT_FIELD_PATH="resource.account",
    )

    assert finding["Resources"] == [{
        "Type": "AwsEc2Instance",
        "Id": f"arn:{partition}:ec2:{region}:123456789012:instance/i-0abc1234def567890",
        "Region": region,
    }]


@pytest.mark.parametrize(
    "resource",
    [
        {"id": INSTANCE_ARN + "/x"},
        {"id": "arn:aws:ec2:us-east-1:12345:instance/i-0abc1234def567890"},
        {"id": "arn:aws-cn:ec2:us-east-1:123456789012:instance/i-0abc1234def567890"},
        {"id": "arn:aws:ec2:us-west-2:123456789012:instance/i-0abc1234def567890"},
        {"id": "i-XYZ", "region": "us-east-1", "account": "123456789012"},
        {"id": "i-0abc1234def567890", "region": "us-east-1:evil", "account": "123456789012"},
        {"id": "i-0abc1234def567890", "region": "us-east-1", "account": "1234"},
        {"id": "i-0abc1234def567890", "region": "us-east-1"},
        {"id": "i-0abc1234def567890", "region": "us-west-2", "account": "123456789012"},
        {"id": "i-0abc1234def567890", "region": "us-east-1", "account": "١" * 12},
        {"id": "i-0abc1234def5", "region": "us-east-1", "account": "123456789012"},
        {"id": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc1234def5"},
        {"id": "arn:aws:ec2:us-east-1:999999999999:instance/i-0abc1234def567890"},
    ],
)
def test_malformed_or_foreign_instance_falls_back_to_other(make_fn, resource):
    finding = _cve_finding(
        make_fn,
        {"resource": resource},
        RESOURCE_REGION_FIELD_PATH="resource.region",
        RESOURCE_ACCOUNT_FIELD_PATH="resource.account",
    )

    assert finding["Resources"] == [{"Type": "Other", "Id": resource["id"]}]


def test_new_paths_unset_leave_finding_unchanged(make_fn):
    finding = _cve_finding(make_fn, {"cve": "CVE-2026-105519", "resource": {"id": "i-0abc1234def567890"}})

    assert "Vulnerabilities" not in finding
    assert finding["Resources"] == [{"Type": "Other", "Id": "i-0abc1234def567890"}]


def test_full_instance_arn_stays_other_without_target_accounts(make_fn):
    fn = make_fn(RESOURCE_ID_FIELD_PATH="resource.id")
    fn.lambda_handler(_event({"severity": "HIGH", "title": "IIS CVE", "resource": {"id": INSTANCE_ARN}}), None)

    assert _imported(fn)["Resources"] == [{"Type": "Other", "Id": INSTANCE_ARN}]


def test_eight_hex_instance_id_is_accepted(make_fn):
    arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc1234"
    assert _cve_finding(make_fn, {"resource": {"id": arn}})["Resources"][0]["Type"] == "AwsEc2Instance"
