from unittest.mock import MagicMock

import pytest

HANDLER = "terraform/lambda/execute_remediation/handler.py"
FINDING = {
    "resource_arn": "AWS::IAM::AccessKey:ASIAEXAMPLE",
    "finding_id": "f-1",
    "account_id": "123456789012",
    "principal_role_name": "app-role",
    "principal_user_name": "alice",
}


@pytest.fixture
def handler(load_module):
    return load_module(HANDLER)


def test_revoke_role_sessions_gets_role_and_account(handler):
    params = handler._document_parameters(FINDING, "remediation-orchestrator-RevokeRoleSessions")

    assert params == {
        "ResourceArn": ["AWS::IAM::AccessKey:ASIAEXAMPLE"],
        "FindingId": ["f-1"],
        "AccountId": ["123456789012"],
        "RoleName": ["app-role"],
    }


def test_revoke_role_sessions_without_a_role_passes_the_sentinel(handler):
    finding = {**FINDING, "principal_role_name": ""}

    params = handler._document_parameters(finding, "remediation-orchestrator-RevokeRoleSessions")

    assert params["RoleName"] == ["unspecified"]


def test_disable_compromised_credentials_gets_user_and_account(handler):
    params = handler._document_parameters(FINDING, "remediation-orchestrator-DisableCompromisedCredentials")

    assert params["AccountId"] == ["123456789012"]
    assert params["UserName"] == ["alice"]


def test_other_documents_get_only_the_base_parameters(handler):
    params = handler._document_parameters(FINDING, "remediation-orchestrator-RevokeOpenSshRdpIngress")

    assert set(params) == {"ResourceArn", "FindingId"}


def test_patch_windows_instance_gets_the_instance_id_not_the_arn(handler):
    finding = {**FINDING, "resource_arn": "arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-0abc1234def567890"}

    params = handler._document_parameters(finding, "remediation-orchestrator-PatchWindowsInstance")

    assert params == {"InstanceId": ["i-0abc1234def567890"], "FindingId": ["f-1"]}


# --- org mode -----------------------------------------------------------

HUB_ARN = "arn:aws:lambda:us-east-1:111111111111:function:remediation-orchestrator-execute-remediation"
MEMBER_ROLE = "remediation-orchestrator-member-execution-role"
MEMBER_FINDING = {**FINDING, "account_id": "222222222222", "resource_arn": "arn:aws:s3:::bucket"}
POLICY = {"action_document": "remediation-orchestrator-S3PublicAccessRemediation"}


class Context:
    invoked_function_arn = HUB_ARN


def make_ssm(status="Success"):
    ssm = MagicMock()
    ssm.start_automation_execution.return_value = {"AutomationExecutionId": "exec-1"}
    ssm.get_automation_execution.return_value = {"AutomationExecution": {"AutomationExecutionStatus": status}}
    return ssm


def test_member_finding_runs_the_shared_document_in_the_member_account(load_module, monkeypatch):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME=MEMBER_ROLE)
    handler._ssm = make_ssm()
    handler._ssm.describe_document.return_value = {
        "Document": {
            "Parameters": [
                {"Name": "ResourceArn"},
                {
                    "Name": "AutomationAssumeRole",
                    "DefaultValue": "arn:aws:iam::111111111111:role/remediation-orchestrator-s3-automation-role",
                },
            ]
        }
    }
    handler._sts = MagicMock()
    handler._sts.assume_role.return_value = {
        "Credentials": {"AccessKeyId": "ASIA", "SecretAccessKey": "s", "SessionToken": "t"}
    }
    member_ssm = make_ssm()
    monkeypatch.setattr(handler.boto3, "client", MagicMock(return_value=member_ssm))

    result = handler.handler({"finding": MEMBER_FINDING, "policy": POLICY}, Context())

    assert handler._sts.assume_role.call_args.kwargs["RoleArn"] == f"arn:aws:iam::222222222222:role/{MEMBER_ROLE}"
    handler._ssm.start_automation_execution.assert_not_called()
    started = member_ssm.start_automation_execution.call_args.kwargs
    assert started["DocumentName"] == (
        "arn:aws:ssm:us-east-1:111111111111:document/remediation-orchestrator-S3PublicAccessRemediation"
    )
    assert started["Parameters"]["AutomationAssumeRole"] == [
        "arn:aws:iam::222222222222:role/remediation-orchestrator-s3-automation-role"
    ]
    assert started["Parameters"]["ResourceArn"] == ["arn:aws:s3:::bucket"]
    assert result["outcome"] == "executed"


def test_hub_account_finding_runs_locally_in_org_mode(load_module):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME=MEMBER_ROLE)
    handler._ssm = make_ssm()
    handler._sts = MagicMock()

    handler.handler({"finding": {**MEMBER_FINDING, "account_id": "111111111111"}, "policy": POLICY}, Context())

    handler._sts.assume_role.assert_not_called()
    started = handler._ssm.start_automation_execution.call_args.kwargs
    assert started["DocumentName"] == "remediation-orchestrator-S3PublicAccessRemediation"
    assert "AutomationAssumeRole" not in started["Parameters"]


def test_other_account_finding_stays_local_outside_org_mode(load_module):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME="")
    handler._ssm = make_ssm(status="Failed")
    handler._sts = MagicMock()

    result = handler.handler({"finding": MEMBER_FINDING, "policy": POLICY}, Context())

    handler._sts.assume_role.assert_not_called()
    assert result["outcome"] == "failed"


# --- status handling, idempotency, parameters ---------------------------

WORKFLOW = "arn:aws:states:us-east-1:111111111111:execution:remediation-orchestrator:run-1"
HUB_FINDING = {**MEMBER_FINDING, "account_id": "111111111111"}


def run_local(load_module, ssm, **event):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME="", POLL_INTERVAL_SECONDS="0")
    handler._ssm = ssm
    handler._sts = MagicMock()
    return handler.handler({"finding": HUB_FINDING, "policy": POLICY, **event}, Context())


@pytest.mark.parametrize("status, outcome", [
    ("CompletedWithSuccess", "executed"),
    ("CompletedWithFailure", "failed"),
    ("Rejected", "failed"),
    ("Exited", "failed"),
    ("ChangeCalculationFailed", "failed"),
    ("ChangeCalendarOverrideRejected", "failed"),
])
def test_every_terminal_status_ends_polling(load_module, status, outcome):
    ssm = make_ssm(status=status)
    result = run_local(load_module, ssm)

    assert ssm.get_automation_execution.call_count == 1
    assert (result["execution_status"], result["outcome"], result["deadline_hit"]) == (status, outcome, False)


def test_an_execution_running_at_the_deadline_is_recorded_as_still_running(load_module, monkeypatch):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME="", POLL_INTERVAL_SECONDS="0")
    handler._ssm = make_ssm(status="InProgress")
    handler._sts = MagicMock()
    # Deadline set at 0; the first poll sees InProgress, then time is up.
    monkeypatch.setattr(handler.time, "monotonic", MagicMock(side_effect=[0, 0, 10_000]))

    result = handler.handler({"finding": HUB_FINDING, "policy": POLICY}, Context())

    assert result["deadline_hit"] is True
    assert result["outcome"] == "failed"
    assert result["execution_status"] == "InProgress (still running at poll deadline)"


def test_a_patch_still_running_at_the_deadline_is_recorded_as_started(load_module, monkeypatch):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME="", POLL_INTERVAL_SECONDS="0")
    handler._ssm = make_ssm(status="InProgress")
    handler._sts = MagicMock()
    monkeypatch.setattr(handler.time, "monotonic", MagicMock(side_effect=[0, 0, 10_000]))
    policy = {**POLICY, "action_document": "remediation-orchestrator-PatchWindowsInstance"}
    finding = {**HUB_FINDING, "resource_arn": "arn:aws:ec2:us-east-1:111111111111:instance/i-0abc1234def567890"}

    result = handler.handler({"finding": finding, "policy": policy}, Context())

    assert result["outcome"] == "executed"
    assert result["execution_status"] == "InProgress (still running at poll deadline)"


def test_another_documents_patch_still_running_at_the_deadline_is_failed(load_module, monkeypatch):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME="", POLL_INTERVAL_SECONDS="0")
    handler._ssm = make_ssm(status="InProgress")
    handler._sts = MagicMock()
    monkeypatch.setattr(handler.time, "monotonic", MagicMock(side_effect=[0, 0, 10_000]))
    policy = {**POLICY, "action_document": "acme-PatchWindowsInstance"}

    result = handler.handler({"finding": HUB_FINDING, "policy": policy}, Context())

    assert result["outcome"] == "failed"


def test_a_retried_invocation_reuses_the_client_token(load_module):
    ssm = make_ssm()
    run_local(load_module, ssm, workflow_execution_arn=WORKFLOW)
    run_local(load_module, ssm, workflow_execution_arn=WORKFLOW)
    first, second = (call.kwargs["ClientToken"] for call in ssm.start_automation_execution.call_args_list)
    assert first == second

    run_local(load_module, ssm, workflow_execution_arn=WORKFLOW.replace("run-1", "run-2"))
    assert ssm.start_automation_execution.call_args.kwargs["ClientToken"] != first


def test_no_client_token_without_a_workflow_execution(load_module):
    ssm = make_ssm()
    run_local(load_module, ssm)
    assert "ClientToken" not in ssm.start_automation_execution.call_args.kwargs


def test_s3_public_access_gets_the_bucket_owner_account(handler):
    params = handler._document_parameters(FINDING, "remediation-orchestrator-S3PublicAccessRemediation")

    assert params["AccountId"] == ["123456789012"]


def test_an_external_document_with_the_same_suffix_gets_no_account_id(handler):
    # External documents are named by full ARN and may not declare AccountId;
    # SSM rejects a parameter a document doesn't declare.
    external = "arn:aws:ssm:us-east-1:999999999999:document/other-S3PublicAccessRemediation"

    params = handler._document_parameters(FINDING, external)

    assert "AccountId" not in params



OWNED_ARN = "arn:aws:ssm:us-east-1:111111111111:document/remediation-orchestrator-S3PublicAccessRemediation"


def test_the_owned_s3_document_named_by_arn_gets_the_bucket_owner_account(handler):
    handler._ssm = make_ssm()

    handler.handler({"finding": {**FINDING, "account_id": "111111111111"}, "policy": {"action_document": OWNED_ARN}},
                    Context())

    started = handler._ssm.start_automation_execution.call_args.kwargs
    assert started["DocumentName"] == "remediation-orchestrator-S3PublicAccessRemediation"
    assert started["Parameters"]["AccountId"] == ["111111111111"]


def test_a_same_named_document_in_another_account_gets_no_account_id(handler):
    handler._ssm = make_ssm()
    other = OWNED_ARN.replace("111111111111", "999999999999")

    handler.handler({"finding": {**FINDING, "account_id": "111111111111"}, "policy": {"action_document": other}},
                    Context())

    started = handler._ssm.start_automation_execution.call_args.kwargs
    assert started["DocumentName"] == other
    assert "AccountId" not in started["Parameters"]


def test_the_owned_s3_document_by_arn_runs_with_the_member_role_in_org_mode(load_module, monkeypatch):
    handler = load_module(HANDLER, MEMBER_EXECUTION_ROLE_NAME=MEMBER_ROLE)
    handler._ssm = make_ssm()
    handler._ssm.describe_document.return_value = {"Document": {"Parameters": [{
        "Name": "AutomationAssumeRole",
        "DefaultValue": "arn:aws:iam::111111111111:role/remediation-orchestrator-s3-automation-role",
    }]}}
    handler._sts = MagicMock()
    handler._sts.assume_role.return_value = {
        "Credentials": {"AccessKeyId": "ASIA", "SecretAccessKey": "s", "SessionToken": "t"}
    }
    member_ssm = make_ssm()
    monkeypatch.setattr(handler.boto3, "client", MagicMock(return_value=member_ssm))

    handler.handler({"finding": MEMBER_FINDING, "policy": {"action_document": OWNED_ARN}}, Context())

    started = member_ssm.start_automation_execution.call_args.kwargs
    assert started["DocumentName"] == OWNED_ARN
    assert started["Parameters"]["AccountId"] == ["222222222222"]
    assert started["Parameters"]["AutomationAssumeRole"] == [
        "arn:aws:iam::222222222222:role/remediation-orchestrator-s3-automation-role"
    ]


def test_an_external_document_named_bare_with_the_same_suffix_gets_no_account_id(handler):
    params = handler._document_parameters(FINDING, "other-S3PublicAccessRemediation")

    assert "AccountId" not in params


def test_the_owned_s3_document_name_comes_from_the_environment(load_module):
    handler = load_module(HANDLER, OWNED_S3_DOCUMENT_NAME="acme-S3PublicAccessRemediation")

    assert handler._document_parameters(FINDING, "acme-S3PublicAccessRemediation")["AccountId"] == ["123456789012"]
    assert "AccountId" not in handler._document_parameters(FINDING, "remediation-orchestrator-S3PublicAccessRemediation")
