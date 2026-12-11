from unittest.mock import MagicMock

import pytest

HANDLER = "terraform/lambda/check_guardrails/handler.py"
HUB_ARN = "arn:aws:lambda:us-east-1:111111111111:function:remediation-orchestrator-check-guardrails"
ENV = {
    "PAUSE_PARAMETER_NAME": "/remediation-orchestrator/paused",
    "PAUSE_PARAMETER_KMS_KEY_ID": "key",
    "RATE_LIMIT_TABLE_NAME": "rate-limit",
    "MEMBER_GUARDRAILS_ROLE_NAME": "remediation-orchestrator-member-guardrails-role",
    "MEMBER_ACCOUNT_IDS": "222222222222",
    "PENDING_APPROVALS_TABLE_NAME": "pending-approvals",
}
POLICY = {"match_id": "s3-public-access", "max_actions_per_hour": 20, "mode": "auto"}
APPROVER = "arn:aws:sts::111111111111:assumed-role/approver/alice"
EXECUTION = "arn:aws:states:us-east-1:111111111111:execution:remediation-orchestrator:run-1"
APPROVAL = {"decision": "approve", "decided_by": APPROVER, "approval_id": "request-1"}


class Context:
    invoked_function_arn = HUB_ARN


def finding(account_id, **extra):
    base = {
        "finding_id": "finding-1",
        "account_id": account_id,
        "region": "us-east-1",
        "resource_arn": "arn:aws:s3:::bucket",
    }
    base.update(extra)
    return base


def pending_item(**overrides):
    item = {
        "approval_id": "request-1",
        "decision": "approve",
        "decided_by": APPROVER,
        "finding_id": "finding-1",
        "policy_id": "s3-public-access",
        "workflow_execution_arn": EXECUTION,
    }
    item.update(overrides)
    return {"Item": {k: {"S": v} for k, v in item.items() if v is not None}}


def recheck_event(**overrides):
    event = {
        "finding": finding("111111111111"),
        "policy": POLICY,
        "recheck": True,
        "approval": APPROVAL,
        "workflow_execution_arn": EXECUTION,
    }
    event.update(overrides)
    return event


@pytest.fixture
def handler(load_module):
    module = load_module(HANDLER, **ENV)
    module._ssm = MagicMock()
    module._ssm.get_parameter.return_value = {"Parameter": {"Value": "false"}}
    module._dynamodb = MagicMock()
    module._dynamodb.update_item.return_value = {"Attributes": {"count": {"N": "1"}}}
    module._tagging = MagicMock()
    module._tagging.get_resources.return_value = {"ResourceTagMappingList": []}
    module._dynamodb.get_item.return_value = pending_item()
    module._iam = MagicMock()
    module._iam.list_user_tags.return_value = {"Tags": []}
    module._iam.list_role_tags.return_value = {"Tags": []}
    module._sts = MagicMock()
    module._sts.assume_role.return_value = {
        "Credentials": {"AccessKeyId": "ASIA", "SecretAccessKey": "s", "SessionToken": "t"}
    }
    return module


def test_member_account_denylist_tag_is_read_in_the_member_account(handler, monkeypatch):
    member_tagging = MagicMock()
    member_tagging.get_resources.return_value = {
        "ResourceTagMappingList": [{"Tags": [{"Key": "do-not-remediate", "Value": "true"}]}]
    }
    monkeypatch.setattr(handler.boto3, "client", MagicMock(return_value=member_tagging))

    result = handler.handler({"finding": finding("222222222222"), "policy": POLICY}, Context())

    assert handler._sts.assume_role.call_args.kwargs["RoleArn"] == (
        "arn:aws:iam::222222222222:role/remediation-orchestrator-member-guardrails-role"
    )
    handler._tagging.get_resources.assert_not_called()
    assert result["guardrail_result"]["allowed"] is False
    assert result["guardrail_result"]["reason"] == "resource_tagged_do_not_remediate"


def test_hub_account_finding_uses_the_local_tagging_client(handler):
    result = handler.handler({"finding": finding("111111111111"), "policy": POLICY}, Context())

    handler._sts.assume_role.assert_not_called()
    handler._tagging.get_resources.assert_called_once()
    assert result["guardrail_result"]["allowed"] is True


def test_wiz_bridge_finding_for_an_instance_in_an_unlisted_account_is_blocked(handler):
    from remediation_common import asff

    wiz = asff.normalize({
        "Id": "wiz/issue-1",
        "ProductArn": "arn:aws:securityhub:us-east-1:111111111111:product/111111111111/default",
        "Title": "IIS CVE",
        "GeneratorId": "wiz/IIS CVE",
        "AwsAccountId": "111111111111",
        "Resources": [{"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:333333333333:instance/i-0abc1234def567890"}],
    }, "111111111111")
    assert wiz["account_id"] == "333333333333"

    result = handler.handler({"finding": wiz, "policy": POLICY}, Context())

    assert result["guardrail_result"] == {"allowed": False, "reason": "account_not_onboarded"}
    handler._sts.assume_role.assert_not_called()


def test_account_that_is_not_onboarded_is_blocked_without_spending_rate_limit(handler):
    result = handler.handler({"finding": finding("333333333333"), "policy": POLICY}, Context())

    assert result["guardrail_result"] == {"allowed": False, "reason": "account_not_onboarded"}
    handler._dynamodb.update_item.assert_not_called()
    handler._sts.assume_role.assert_not_called()


def test_blocked_attempts_trip_the_breaker_at_the_multiplier(handler):
    class ConditionalCheckFailedException(Exception):
        pass

    handler._dynamodb.exceptions.ConditionalCheckFailedException = ConditionalCheckFailedException
    # First call is the real check and is over the limit. The second is the
    # breaker's own count, which reports 3x the policy's 20 per hour.
    handler._dynamodb.update_item.side_effect = [
        ConditionalCheckFailedException(),
        {"Attributes": {"count": {"N": "60"}}},
    ]

    result = handler.handler({"finding": finding("111111111111"), "policy": POLICY}, Context())

    assert result["guardrail_result"]["allowed"] is False
    handler._ssm.put_parameter.assert_called_once()


def test_recheck_after_approval_honors_a_breaker_set_while_waiting(handler):
    handler._ssm.get_parameter.return_value = {"Parameter": {"Value": "true"}}

    result = handler.handler(recheck_event(), Context())

    assert result["guardrail_result"]["allowed"] is False
    assert result["guardrail_result"]["reason"] == "circuit_breaker_paused"
    # The approved finding was already counted; a recheck must not count it
    # again or trip the breaker.
    handler._dynamodb.update_item.assert_not_called()
    handler._ssm.put_parameter.assert_not_called()


def test_recheck_after_approval_honors_a_tag_added_while_waiting(handler):
    handler._tagging.get_resources.return_value = {
        "ResourceTagMappingList": [{"Tags": [{"Key": "do-not-remediate", "Value": "true"}]}]
    }

    result = handler.handler(recheck_event(), Context())

    assert result["guardrail_result"]["allowed"] is False
    assert result["guardrail_result"]["reason"] == "resource_tagged_do_not_remediate"
    handler._dynamodb.update_item.assert_not_called()


def test_recheck_allows_when_nothing_changed(handler):
    result = handler.handler(recheck_event(), Context())

    assert result["guardrail_result"]["allowed"] is True
    assert result["guardrail_result"]["rate_limit"]["reason"] == "counted_before_approval"


def test_recheck_requires_a_literal_true(handler):
    # Only the state machine's literal flag skips the rate limit.
    handler.handler(
        {"finding": finding("111111111111"), "policy": POLICY, "recheck": "yes"}, Context()
    )

    handler._dynamodb.update_item.assert_called_once()


@pytest.mark.parametrize("mode", ["dry_run", "ignore"])
def test_non_acting_mode_is_not_counted_and_never_trips_the_breaker(handler, mode):
    # 30 dry_run findings an hour against the default policy's limit of 10
    # used to trip the org-wide breaker; severity-floored findings (mode
    # ignore) also spent the acting rule's budget.
    policy = {"match_id": "default", "max_actions_per_hour": 10, "mode": mode}

    for _ in range(30):
        result = handler.handler({"finding": finding("111111111111"), "policy": policy}, Context())

    handler._dynamodb.update_item.assert_not_called()
    handler._ssm.put_parameter.assert_not_called()
    assert result["guardrail_result"]["allowed"] is True
    assert result["guardrail_result"]["rate_limit"]["reason"] == "not_counted_non_acting_mode"


def test_approval_required_mode_is_counted(handler):
    policy = dict(POLICY, mode="approval_required")

    handler.handler({"finding": finding("111111111111"), "policy": policy}, Context())

    handler._dynamodb.update_item.assert_called_once()


def test_finding_from_another_region_is_blocked_before_counting(handler):
    result = handler.handler(
        {"finding": finding("111111111111", region="eu-west-1"), "policy": POLICY}, Context()
    )

    assert result["guardrail_result"] == {"allowed": False, "reason": "region_not_served"}
    handler._dynamodb.update_item.assert_not_called()
    handler._tagging.get_resources.assert_not_called()


def test_other_account_is_not_onboarded_outside_org_mode(load_module):
    settings = dict(ENV, MEMBER_ACCOUNT_IDS="", MEMBER_GUARDRAILS_ROLE_NAME="")
    module = load_module(HANDLER, **settings)
    module._dynamodb = MagicMock()

    result = module.handler({"finding": finding("333333333333"), "policy": POLICY}, Context())

    assert result["guardrail_result"] == {"allowed": False, "reason": "account_not_onboarded"}
    module._dynamodb.update_item.assert_not_called()


def test_tagged_iam_user_behind_an_access_key_finding_is_blocked(handler):
    handler._iam.list_user_tags.return_value = {"Tags": [{"Key": "do-not-remediate", "Value": "true"}]}
    access_key = finding(
        "111111111111", resource_arn="AWS::IAM::AccessKey:ASIAEXAMPLE", principal_user_name="ci-bot"
    )

    result = handler.handler({"finding": access_key, "policy": POLICY}, Context())

    handler._iam.list_user_tags.assert_called_once_with(UserName="ci-bot")
    assert result["guardrail_result"]["allowed"] is False
    assert result["guardrail_result"]["reason"] == "principal_tagged_do_not_remediate"


def test_tagged_role_is_read_in_the_member_account(handler, monkeypatch):
    member_iam = MagicMock()
    member_iam.list_role_tags.return_value = {"Tags": [{"Key": "do-not-remediate", "Value": "TRUE"}]}
    member_tagging = MagicMock()
    member_tagging.get_resources.return_value = {"ResourceTagMappingList": []}
    clients = {"iam": member_iam, "resourcegroupstaggingapi": member_tagging}
    monkeypatch.setattr(handler.boto3, "client", lambda service, **kwargs: clients[service])
    exfil = finding(
        "222222222222",
        resource_arn="arn:aws:ec2:us-east-1:222222222222:instance/i-1",
        principal_role_name="app-role",
    )

    result = handler.handler({"finding": exfil, "policy": POLICY}, Context())

    member_iam.list_role_tags.assert_called_once_with(RoleName="app-role")
    handler._iam.list_role_tags.assert_not_called()
    assert result["guardrail_result"]["reason"] == "principal_tagged_do_not_remediate"


class NoSuchEntity(Exception):
    response = {"Error": {"Code": "NoSuchEntity"}}


def test_principal_that_no_longer_exists_is_not_a_pipeline_failure(handler):
    # GuardDuty sample findings name "GeneratedFindingUserName"; a real
    # finding can outlive its user. Neither has a tag left to honor.
    handler._iam.list_user_tags.side_effect = NoSuchEntity()

    result = handler.handler(
        {"finding": finding("111111111111", principal_user_name="GeneratedFindingUserName"), "policy": POLICY},
        Context(),
    )

    assert result["guardrail_result"]["allowed"] is True


def test_principal_tag_read_error_fails_closed(handler):
    handler._iam.list_user_tags.side_effect = RuntimeError("AccessDenied")

    with pytest.raises(RuntimeError):
        handler.handler(
            {"finding": finding("111111111111", principal_user_name="ci-bot"), "policy": POLICY}, Context()
        )


def test_recheck_verifies_the_reserved_approval(handler):
    result = handler.handler(recheck_event(), Context())

    handler._dynamodb.get_item.assert_called_once_with(
        TableName="pending-approvals", Key={"approval_id": {"S": "request-1"}}, ConsistentRead=True
    )
    assert result["guardrail_result"]["allowed"] is True


@pytest.mark.parametrize(
    "approval, item",
    [
        # Forged SendTaskSuccess with a leaked token: no approval id at all.
        ({"decision": "approve", "decided_by": APPROVER}, pending_item()),
        # Forged approver name.
        (dict(APPROVAL, decided_by="arn:aws:sts::111111111111:assumed-role/x/mallory"), pending_item()),
        # Approval id that was never reserved.
        (APPROVAL, {}),
        # Reserved as a denial.
        (APPROVAL, pending_item(decision="deny")),
        # Reserved for a different finding.
        (APPROVAL, pending_item(finding_id="finding-2")),
        # Reserved for another execution.
        (APPROVAL, pending_item(workflow_execution_arn=EXECUTION + "-other")),
        (None, pending_item()),
    ],
)
def test_recheck_blocks_an_unverified_approval(handler, approval, item):
    handler._dynamodb.get_item.return_value = item

    result = handler.handler(recheck_event(approval=approval), Context())

    assert result["guardrail_result"]["allowed"] is False
    assert result["guardrail_result"]["reason"] == "approval_not_verified"


def test_recheck_blocks_an_approval_not_bound_to_this_execution(handler):
    # An unbound item could be another execution's approval of the same
    # finding and policy, replayed with a leaked token. Executions started
    # before the upgrade never reach here with an approval (OPERATIONS.md).
    handler._dynamodb.get_item.return_value = pending_item(workflow_execution_arn=None)

    result = handler.handler(recheck_event(), Context())

    assert result["guardrail_result"]["allowed"] is False
    assert result["guardrail_result"]["reason"] == "approval_not_verified"


def test_approval_lookup_error_fails_closed(handler):
    handler._dynamodb.get_item.side_effect = RuntimeError("throttled")

    with pytest.raises(RuntimeError):
        handler.handler(recheck_event(), Context())


@pytest.mark.parametrize("resource_arn, call, kwargs", [
    ("arn:aws:iam::111111111111:user/team/ci-bot", "list_user_tags", {"UserName": "ci-bot"}),
    ("arn:aws-us-gov:iam::111111111111:role/service/app-role", "list_role_tags", {"RoleName": "app-role"}),
])
def test_an_iam_principal_named_by_the_resource_arn_has_its_own_tag_read(handler, resource_arn, call, kwargs):
    # Security Hub IAM.3/IAM.22 name the user as the resource, and the
    # tagging API returns no IAM user or role tags.
    getattr(handler._iam, call).return_value = {"Tags": [{"Key": "do-not-remediate", "Value": "true"}]}

    result = handler.handler(
        {"finding": finding("111111111111", resource_arn=resource_arn), "policy": POLICY}, Context()
    )

    getattr(handler._iam, call).assert_called_once_with(**kwargs)
    assert result["guardrail_result"]["reason"] == "principal_tagged_do_not_remediate"


def test_resource_principal_and_finding_principal_are_both_checked(handler):
    handler._iam.list_user_tags.return_value = {"Tags": [{"Key": "do-not-remediate", "Value": "true"}]}
    both = finding(
        "111111111111", resource_arn="arn:aws:iam::111111111111:user/ci-bot", principal_role_name="app-role"
    )

    result = handler.handler({"finding": both, "policy": POLICY}, Context())

    handler._iam.list_user_tags.assert_called_once_with(UserName="ci-bot")
    handler._iam.list_role_tags.assert_called_once_with(RoleName="app-role")
    assert result["guardrail_result"]["allowed"] is False


def test_a_bare_bucket_name_is_checked_as_a_bucket_arn(handler):
    handler._tagging.get_resources.return_value = {
        "ResourceTagMappingList": [{"Tags": [{"Key": "do-not-remediate", "Value": "true"}]}]
    }
    bucket = finding("111111111111", resource_arn="my-bucket", resource_type="AwsS3Bucket")

    result = handler.handler({"finding": bucket, "policy": POLICY}, Context())

    handler._tagging.get_resources.assert_called_once_with(ResourceARNList=["arn:aws:s3:::my-bucket"])
    assert result["guardrail_result"]["reason"] == "resource_tagged_do_not_remediate"


def test_a_bare_name_routed_to_the_s3_playbook_is_checked_as_a_bucket_arn(handler):
    # Wiz imports resources as type "Other".
    handler._tagging.get_resources.return_value = {
        "ResourceTagMappingList": [{"Tags": [{"Key": "do-not-remediate", "Value": "true"}]}]
    }
    bucket = finding("111111111111", resource_arn="my-bucket", resource_type="Other")
    policy = {**POLICY, "action_document": "remediation-orchestrator-S3PublicAccessRemediation"}

    result = handler.handler({"finding": bucket, "policy": policy}, Context())

    handler._tagging.get_resources.assert_called_once_with(ResourceARNList=["arn:aws:s3:::my-bucket"])
    assert result["guardrail_result"]["reason"] == "resource_tagged_do_not_remediate"
