from unittest.mock import MagicMock

import pytest

SCRIPT = "scripts/patch_now.py"
HUB = "111111111111"
MEMBER = "222222222222"


def _ssm(nodes, paused="false"):
    ssm = MagicMock()
    ssm.get_parameter.return_value = {"Parameter": {"Value": paused}}
    ssm.get_paginator.return_value.paginate.return_value = [{"InstanceInformationList": nodes}]
    ssm.start_automation_execution.return_value = {"AutomationExecutionId": "exec-1"}
    return ssm


@pytest.fixture
def env(load_module, monkeypatch):
    module = load_module(SCRIPT)
    hub_ssm = _ssm([{"InstanceId": "i-0aaaaaaaaaaaaaaaa", "PingStatus": "Online"},
                    {"InstanceId": "i-0bbbbbbbbbbbbbbbb", "PingStatus": "ConnectionLost"}])
    member_ssm = _ssm([{"InstanceId": "i-0cccccccccccccccc", "PingStatus": "Online"}])
    session = MagicMock(region_name="us-gov-west-1")
    sts = MagicMock()
    sts.get_caller_identity.return_value = {
        "Account": HUB, "Arn": f"arn:aws-us-gov:sts::{HUB}:assumed-role/patch-now/gha",
    }
    sts.assume_role.return_value = {"Credentials": {
        "AccessKeyId": "a", "SecretAccessKey": "s", "SessionToken": "t"}}
    session.client.side_effect = lambda name, **_: sts if name == "sts" else hub_ssm
    table = session.resource.return_value.Table.return_value
    monkeypatch.setattr(module.boto3, "client", lambda *_, **__: member_ssm)
    return module, session, sts, hub_ssm, member_ssm, table


def test_dry_run_starts_nothing_and_writes_no_ledger(env):
    module, session, _, hub_ssm, member_ssm, table = env

    rows, failed = module.run(module.parse_args(["--accounts", MEMBER, "--dry-run"]), session)

    hub_ssm.start_automation_execution.assert_not_called()
    member_ssm.start_automation_execution.assert_not_called()
    table.put_item.assert_not_called()
    assert not failed
    assert [r[2] for r in rows] == [1, 1]


def test_tripped_circuit_breaker_refuses(env):
    module, session, _, hub_ssm, _, table = env
    hub_ssm.get_parameter.return_value = {"Parameter": {"Value": "true"}}

    with pytest.raises(SystemExit, match="Circuit breaker"):
        module.run(module.parse_args([]), session)

    hub_ssm.start_automation_execution.assert_not_called()
    table.put_item.assert_not_called()


def test_own_account_runs_by_name_and_member_by_shared_arn_through_the_assumed_role(env):
    module, session, sts, hub_ssm, member_ssm, _ = env

    module.run(module.parse_args(["--accounts", MEMBER, "--kb-ids", "KB5070001"]), session)

    hub_call = hub_ssm.start_automation_execution.call_args.kwargs
    assert hub_call["DocumentName"] == "remediation-orchestrator-PatchWindowsInstance"
    # Only the online node is targeted.
    assert hub_call["Targets"] == [{"Key": "ParameterValues", "Values": ["i-0aaaaaaaaaaaaaaaa"]}]
    assert hub_call["TargetParameterName"] == "InstanceId"
    assert (hub_call["MaxConcurrency"], hub_call["MaxErrors"]) == ("10%", "10%")
    assert hub_call["Parameters"]["KbIds"] == ["KB5070001"]
    assert hub_call["Parameters"]["AutomationAssumeRole"] == [
        f"arn:aws-us-gov:iam::{HUB}:role/remediation-orchestrator-patch-automation-role"]

    sts.assume_role.assert_called_once()
    assert sts.assume_role.call_args.kwargs["RoleArn"] == (
        f"arn:aws-us-gov:iam::{MEMBER}:role/remediation-orchestrator-member-execution-role")
    member_call = member_ssm.start_automation_execution.call_args.kwargs
    assert member_call["DocumentName"] == (
        f"arn:aws-us-gov:ssm:us-gov-west-1:{HUB}:document/remediation-orchestrator-PatchWindowsInstance")
    assert member_call["Parameters"]["AutomationAssumeRole"] == [
        f"arn:aws-us-gov:iam::{MEMBER}:role/remediation-orchestrator-patch-automation-role"]


def test_no_kb_ids_runs_the_baseline_and_tag_filters_the_nodes(env):
    module, session, _, hub_ssm, _, _ = env

    module.run(module.parse_args(["--target-tag", "PatchGroup=iis"]), session)

    assert "KbIds" not in hub_ssm.start_automation_execution.call_args.kwargs["Parameters"]
    filters = hub_ssm.get_paginator.return_value.paginate.call_args.kwargs["Filters"]
    assert {"Key": "tag:PatchGroup", "Values": ["iis"]} in filters


def test_each_started_execution_gets_a_ledger_item(env):
    module, session, _, _, _, table = env

    module.run(module.parse_args(["--accounts", MEMBER]), session)

    items = [c.kwargs["Item"] for c in table.put_item.call_args_list]
    assert [i["account_id"] for i in items] == [HUB, MEMBER]
    assert all(i["generator_id"] == "patch_now" and i["execution_id"] == "exec-1" for i in items)
    assert all(i["outcome"] == "executed" and i["policy_id"] == "patch_now" for i in items)


def test_a_failing_account_does_not_stop_the_others(env):
    module, session, sts, hub_ssm, _, _ = env
    sts.assume_role.side_effect = RuntimeError("AccessDenied")

    rows, failed = module.run(module.parse_args(["--accounts", MEMBER]), session)

    assert failed
    hub_ssm.start_automation_execution.assert_called_once()
    assert rows[-1][3].startswith("ERROR")


@pytest.mark.parametrize("argv", [
    ["--kb-ids", "5070001"], ["--kb-ids", "KB1;rm"], ["--accounts", "12345"], ["--target-tag", "novalue"],
])
def test_bad_input_is_rejected(load_module, argv):
    module = load_module(SCRIPT)
    with pytest.raises(SystemExit):
        module.parse_args(argv)
