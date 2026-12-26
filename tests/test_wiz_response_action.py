import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError
from remediation_common import asff
from remediation_common.policy import select_policy

SCRIPT = "scripts/wiz-response-action/send_to_orchestrator.py"
ACCOUNT = "111122223333"
HUB = "999999999999"
INSTANCE = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0123456789abcdef0"
SECURITY_GROUP = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0123456789abcdef0"
BUCKET = "arn:aws:s3:::my-bucket"
USER = f"arn:aws:iam::{ACCOUNT}:user/team/a/alice"


@pytest.fixture
def action(load_module, monkeypatch):
    # The wiz package exists only inside Outpost Lite.
    for name in ("wiz", "wiz.context", "wiz.models", "wiz.logger", "wiz.safe_remediate"):
        monkeypatch.setitem(sys.modules, name, ModuleType(name))
    sys.modules["wiz.context"].AwsRemediationContext = object
    sys.modules["wiz.models"].TargetRemediationArgs = object
    sys.modules["wiz.logger"].logger = MagicMock()
    sys.modules["wiz.safe_remediate"].remediate_and_log_error = MagicMock()
    module = load_module(SCRIPT)
    module.ORCHESTRATOR_REGION = "us-east-1"
    return module


def _context(arn, region="us-east-1", partition="aws", account=ACCOUNT):
    securityhub, sts = MagicMock(), MagicMock()
    securityhub.batch_import_findings.return_value = {"FailedCount": 0}
    sts.get_caller_identity.return_value = {"Account": account}
    session = MagicMock()
    session.get_partition_for_region.return_value = partition
    session.client.side_effect = lambda service, **_: {"securityhub": securityhub, "sts": sts}[service]
    context = MagicMock()
    context.get_session.return_value = session
    context.get_remediation_args.return_value = SimpleNamespace(providerUniqueId=arn, name="n", region=region)
    context.securityhub = securityhub
    return context


def _handoff(action, arn, **kwargs):
    context = _context(arn, **kwargs)
    action.remediate(context)
    context.get_session.return_value.client.assert_any_call("securityhub", region_name=action.ORCHESTRATOR_REGION)
    (finding,) = context.securityhub.batch_import_findings.call_args.kwargs["Findings"]
    return finding


@pytest.mark.parametrize(
    ("arn", "resource_type", "region"),
    [
        (BUCKET, "AwsS3Bucket", "us-east-1"),
        (SECURITY_GROUP, "AwsEc2SecurityGroup", "us-east-1"),
        (INSTANCE, "AwsEc2Instance", "us-east-1"),
        # IAM is global: whatever region Wiz reports, it goes to the orchestrator's.
        (USER, "AwsIamUser", "global"),
        (f"arn:aws:iam::{ACCOUNT}:user/bob", "AwsIamUser", None),
    ],
)
def test_supported_resource_reaches_the_owning_account(action, arn, resource_type, region):
    finding = _handoff(action, arn, region=region)

    assert finding["ProductArn"] == f"arn:aws:securityhub:us-east-1:{ACCOUNT}:product/{ACCOUNT}/default"
    assert finding["GeneratorId"] == "wiz/action/handoff"
    assert finding["Severity"] == {"Label": "HIGH"}
    assert finding["Resources"] == [{"Type": resource_type, "Id": arn, "Region": "us-east-1", "Partition": "aws"}]

    normalized = asff.normalize(finding, hub_account_id=HUB)
    assert normalized["account_id"] == ACCOUNT
    assert normalized["region"] == "us-east-1"
    assert (normalized["resource_type"], normalized["resource_arn"]) == (resource_type, arn)
    assert normalized["product"] == f"{ACCOUNT}/default"
    assert "rerouted_from_account_id" not in normalized
    assert asff.should_process(normalized)


def test_instance_in_the_hub_account_is_not_rerouted(action):
    normalized = asff.normalize(_handoff(action, INSTANCE), hub_account_id=ACCOUNT)

    assert normalized["account_id"] == ACCOUNT
    assert "rerouted_from_account_id" not in normalized


def test_documented_policy_matches_by_generator_and_resource_type(action):
    def rule(match_id, value, resource_type):
        return {"match_id": match_id, "match_field": "generator_id", "match_value": value, "resource_type": resource_type}

    items = [
        {"match_id": "default", "match_value": ""},
        rule("wiz-bridge", "wiz/", ""),
        rule("wiz-handoff-s3", "wiz/action/handoff", "AwsS3Bucket"),
        rule("wiz-handoff-instance", "wiz/action/handoff", "AwsEc2Instance"),
        rule("wiz-patch-instance", "wiz/action/patch", "AwsEc2Instance"),
    ]

    assert select_policy(items, asff.normalize(_handoff(action, BUCKET), HUB))["match_id"] == "wiz-handoff-s3"
    assert select_policy(items, asff.normalize(_handoff(action, INSTANCE), HUB))["match_id"] == "wiz-handoff-instance"
    action.ACTION_NAME = "patch"
    assert select_policy(items, asff.normalize(_handoff(action, INSTANCE), HUB))["match_id"] == "wiz-patch-instance"


def test_govcloud_partition(action):
    action.ORCHESTRATOR_REGION = "us-gov-west-1"
    arn = f"arn:aws-us-gov:ec2:us-gov-west-1:{ACCOUNT}:instance/i-0123456789abcdef0"

    finding = _handoff(action, arn, partition="aws-us-gov")

    assert finding["ProductArn"] == f"arn:aws-us-gov:securityhub:us-gov-west-1:{ACCOUNT}:product/{ACCOUNT}/default"
    assert finding["Resources"][0]["Partition"] == "aws-us-gov"
    assert asff.normalize(finding, HUB)["region"] == "us-gov-west-1"


@pytest.mark.parametrize(
    ("arn", "kwargs", "orchestrator_region", "message"),
    [
        (BUCKET, {}, "", "ORCHESTRATOR_REGION is not set"),
        (f"arn:aws:iam::{ACCOUNT}:role/admin", {}, "us-east-1", "Unsupported resource"),
        (f"arn:aws:rds:us-east-1:{ACCOUNT}:db:prod", {}, "us-east-1", "Unsupported resource"),
        ("i-0123456789abcdef0", {}, "us-east-1", "Unsupported resource"),
        (None, {}, "us-east-1", "Unsupported resource"),
        ("arn:aws:s3:::my-bucket/key.txt", {}, "us-east-1", "Unsupported resource"),
        (INSTANCE + "\n", {}, "us-east-1", "Unsupported resource"),
        # Non-ASCII digits must not pass as an account id.
        (INSTANCE.replace(ACCOUNT, "１１１１２２２２３３３３"), {}, "us-east-1", "Unsupported resource"),
        (INSTANCE, {"account": "444455556666"}, "us-east-1", "is not in account 444455556666"),
        (USER, {"account": "444455556666"}, "us-east-1", "is not in account 444455556666"),
        (INSTANCE.replace("us-east-1", "us-west-2"), {}, "us-east-1", "region us-west-2"),
        (SECURITY_GROUP.replace("us-east-1", "us-west-2"), {}, "us-east-1", "region us-west-2"),
        (BUCKET, {"region": "eu-west-1"}, "us-east-1", "region eu-west-1"),
        (BUCKET, {"region": None}, "us-east-1", "not given"),
        (BUCKET, {"region": ""}, "us-east-1", "not given"),
        (BUCKET, {"partition": "aws-us-gov"}, "us-gov-west-1", "partition aws"),
    ],
)
def test_rejection_raises_and_imports_nothing(action, arn, kwargs, orchestrator_region, message):
    action.ORCHESTRATOR_REGION = orchestrator_region
    context = _context(arn, **kwargs)

    with pytest.raises(ValueError, match=message):
        action.remediate(context)

    context.securityhub.batch_import_findings.assert_not_called()


def test_rejected_import_fails_the_run(action):
    context = _context(BUCKET)
    context.securityhub.batch_import_findings.return_value = {
        "FailedCount": 1,
        "FailedFindings": [{"ErrorCode": "InvalidInput"}],
    }

    with pytest.raises(RuntimeError, match="InvalidInput"):
        action.remediate(context)

    action.logger.info.assert_not_called()


def test_client_error_fails_the_run(action):
    context = _context(BUCKET)
    context.securityhub.batch_import_findings.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException"}}, "BatchImportFindings"
    )

    with pytest.raises(ClientError):
        action.remediate(context)

    action.logger.info.assert_not_called()


def test_each_run_gets_its_own_finding_id_and_logs_it(action):
    first = _handoff(action, BUCKET)["Id"]
    second = _handoff(action, BUCKET)["Id"]

    assert first != second
    assert first.startswith("wiz/action/handoff/")
    assert action.logger.info.call_args.kwargs["finding_id"] == second
