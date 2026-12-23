from unittest.mock import MagicMock

import pytest

SCRIPT = "scripts/patch_now.py"
HUB = "111111111111"
MEMBER = "222222222222"


def _node(instance_id, ping="Online", platform="Windows"):
    return {"InstanceId": instance_id, "PingStatus": ping, "PlatformType": platform}


def _ssm(nodes):
    ssm = MagicMock()
    ssm.get_parameter.return_value = {"Parameter": {"Value": "false"}}
    ssm.get_paginator.return_value.paginate.return_value = [{"InstanceInformationList": nodes}]
    ssm.start_automation_execution.return_value = {"AutomationExecutionId": "exec-1"}
    return ssm


def _ec2(tagged=(), windows=()):
    """tagged: do-not-remediate=true instances; windows: (id, state, name) Windows EC2 instances."""
    def paginate(Filters):
        if Filters[0]["Name"] == "platform":
            instances = [{"InstanceId": i, "State": {"Name": s}, "Tags": [{"Key": "Name", "Value": n}]}
                         for i, s, n in windows]
        else:
            instances = [{"InstanceId": i, "Tags": [{"Key": "do-not-remediate", "Value": "True"}]} for i in tagged]
        return [{"Reservations": [{"Instances": instances}]}]
    ec2 = MagicMock()
    ec2.get_paginator.return_value.paginate.side_effect = paginate
    return ec2


def _session(region, ssm, ec2, sts=None):
    session = MagicMock(region_name=region)
    session.client.side_effect = lambda name, **_: {"sts": sts, "ssm": ssm, "ec2": ec2}[name]
    return session


@pytest.fixture
def env(load_module, monkeypatch):
    module = load_module(SCRIPT)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    hub_ssm = _ssm([_node("i-0aaaaaaaaaaaaaaaa"), _node("i-0bbbbbbbbbbbbbbbb", ping="ConnectionLost"),
                    _node("i-0dddddddddddddddd", platform="Linux")])
    hub_ec2 = _ec2()
    member_ssm = _ssm([_node("i-0cccccccccccccccc")])
    sts = MagicMock()
    sts.get_caller_identity.return_value = {
        "Account": HUB, "Arn": f"arn:aws-us-gov:sts::{HUB}:assumed-role/patch-now/gha",
    }
    sts.assume_role.return_value = {"Credentials": {
        "AccessKeyId": "a", "SecretAccessKey": "s", "SessionToken": "t"}}
    session = _session("us-gov-west-1", hub_ssm, hub_ec2, sts)
    member_session = _session(None, member_ssm, _ec2())
    monkeypatch.setattr(module.boto3, "Session", lambda **_: member_session)
    table = session.resource.return_value.Table.return_value
    table.query.return_value = {"Items": []}
    return module, session, sts, hub_ssm, hub_ec2, member_ssm, table


def test_dry_run_starts_nothing_and_writes_no_ledger(env):
    module, session, _, hub_ssm, _, member_ssm, table = env

    rows, failed = module.run(module.parse_args(["--accounts", MEMBER, "--dry-run"]), session)

    hub_ssm.start_automation_execution.assert_not_called()
    member_ssm.start_automation_execution.assert_not_called()
    table.put_item.assert_not_called()
    assert not failed
    assert [r[2] for r in rows] == [1, 1]


def test_tripped_circuit_breaker_refuses(env):
    module, session, _, hub_ssm, _, _, table = env
    hub_ssm.get_parameter.return_value = {"Parameter": {"Value": "true"}}

    with pytest.raises(SystemExit, match="Circuit breaker"):
        module.run(module.parse_args([]), session)

    hub_ssm.start_automation_execution.assert_not_called()
    table.put_item.assert_not_called()


def test_breaker_tripped_mid_run_stops_later_starts(env):
    module, session, _, hub_ssm, _, member_ssm, _ = env
    # Initial check and the hub's start see "false"; the member's start sees "true".
    hub_ssm.get_parameter.side_effect = [{"Parameter": {"Value": v}} for v in ("false", "false", "true")]

    rows, failed = module.run(module.parse_args(["--accounts", MEMBER]), session)

    hub_ssm.start_automation_execution.assert_called_once()
    member_ssm.start_automation_execution.assert_not_called()
    assert failed and rows[-1][3] == "NOT STARTED: circuit breaker tripped"


def test_own_account_runs_by_name_and_member_by_shared_arn_through_the_patch_now_role(env):
    module, session, sts, hub_ssm, _, member_ssm, _ = env

    module.run(module.parse_args(["--accounts", MEMBER, "--kb-ids", "KB5070001"]), session)

    hub_call = hub_ssm.start_automation_execution.call_args.kwargs
    assert hub_call["DocumentName"] == "remediation-orchestrator-PatchWindowsInstance"
    # Only the online Windows node is targeted.
    assert hub_call["Targets"] == [{"Key": "ParameterValues", "Values": ["i-0aaaaaaaaaaaaaaaa"]}]
    assert hub_call["TargetParameterName"] == "InstanceId"
    assert (hub_call["MaxConcurrency"], hub_call["MaxErrors"]) == ("10%", "10%")
    assert hub_call["Parameters"]["KbIds"] == ["KB5070001"]
    assert hub_call["Parameters"]["AutomationAssumeRole"] == [
        f"arn:aws-us-gov:iam::{HUB}:role/remediation-orchestrator-patch-automation-role"]

    sts.assume_role.assert_called_once()
    assert sts.assume_role.call_args.kwargs["RoleArn"] == (
        f"arn:aws-us-gov:iam::{MEMBER}:role/remediation-orchestrator-member-patch-now-role")
    member_call = member_ssm.start_automation_execution.call_args.kwargs
    assert member_call["DocumentName"] == (
        f"arn:aws-us-gov:ssm:us-gov-west-1:{HUB}:document/remediation-orchestrator-PatchWindowsInstance")
    assert member_call["Parameters"]["AutomationAssumeRole"] == [
        f"arn:aws-us-gov:iam::{MEMBER}:role/remediation-orchestrator-patch-automation-role"]


def test_tag_filter_is_not_combined_with_platform_filter(env):
    module, session, _, hub_ssm, _, _, _ = env

    module.run(module.parse_args(["--target-tag", "PatchGroup=iis"]), session)

    assert "KbIds" not in hub_ssm.start_automation_execution.call_args.kwargs["Parameters"]
    filters = hub_ssm.get_paginator.return_value.paginate.call_args.kwargs["Filters"]
    assert filters == [{"Key": "tag:PatchGroup", "Values": ["iis"]}]


def test_do_not_remediate_and_hybrid_nodes_are_excluded(load_module):
    module = load_module(SCRIPT)
    ssm = _ssm([_node("i-0aaaaaaaaaaaaaaaa"), _node("i-0eeeeeeeeeeeeeeee"), _node("mi-0ffffffffffffffff")])
    targets, notes, unmanaged = module.windows_nodes(ssm, _ec2(tagged=["i-0eeeeeeeeeeeeeeee"]), "")

    assert targets == ["i-0aaaaaaaaaaaaaaaa"]
    assert dict(notes) == {
        "tagged do-not-remediate=true": ["i-0eeeeeeeeeeeeeeee"],
        "hybrid, do-not-remediate not checkable": ["mi-0ffffffffffffffff"],
    }
    assert unmanaged == []


def test_a_node_tagged_after_the_listing_is_not_patched(env):
    module, session, _, hub_ssm, hub_ec2, member_ssm, table = env
    untagged, tagged = _ec2(), _ec2(tagged=["i-0aaaaaaaaaaaaaaaa"])
    # Listing: the denylist and the unmanaged pass. Then the check before the start.
    hub_ec2.get_paginator.side_effect = [
        untagged.get_paginator(), untagged.get_paginator(), tagged.get_paginator()]

    rows, failed = module.run(module.parse_args(["--accounts", MEMBER]), session)

    hub_ssm.start_automation_execution.assert_not_called()
    member_ssm.start_automation_execution.assert_called_once()
    assert failed and rows[0][3] == "NOT STARTED: now tagged do-not-remediate: i-0aaaaaaaaaaaaaaaa"
    assert table.put_item.call_count == 1


def test_windows_ec2_unknown_to_ssm_is_reported_and_known_nodes_are_not(load_module):
    module = load_module(SCRIPT)
    ssm = _ssm([_node("i-0aaaaaaaaaaaaaaaa"), _node("i-0bbbbbbbbbbbbbbbb", ping="ConnectionLost"),
                _node("mi-0ffffffffffffffff")])
    ec2 = _ec2(windows=[("i-0aaaaaaaaaaaaaaaa", "running", "web1"), ("i-0bbbbbbbbbbbbbbbb", "running", "web2"),
                        ("i-0eeeeeeeeeeeeeeee", "stopped", "iis-old")])

    _, _, unmanaged = module.windows_nodes(ssm, ec2, "PatchGroup=iis")

    # Online and offline SSM nodes are both known; the hybrid mi- node has no EC2 side.
    assert unmanaged == [("i-0eeeeeeeeeeeeeeee", "stopped", "iis-old")]
    filters = ec2.get_paginator.return_value.paginate.call_args.kwargs["Filters"]
    assert {"Name": "platform", "Values": ["windows"]} in filters
    assert {"Name": "tag:PatchGroup", "Values": ["iis"]} in filters


@pytest.mark.parametrize("dry_run", [True, False])
def test_unmanaged_windows_ec2_is_reported_with_step_summary(env, monkeypatch, tmp_path, capsys, dry_run):
    module, session, sts, hub_ssm, _, _, _ = env
    hub_ec2 = _ec2(windows=[("i-0eeeeeeeeeeeeeeee", "running", "iis|edge")])
    session.client.side_effect = lambda name, **_: {"sts": sts, "ssm": hub_ssm, "ec2": hub_ec2}[name]
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))

    rows, failed = module.run(module.parse_args(["--dry-run"] if dry_run else []), session)

    out = capsys.readouterr().out
    assert f"{HUB} us-gov-west-1: WINDOWS EC2 NOT MANAGED BY SSM (not patched): 1" in out
    assert "Windows EC2 not managed by SSM (not patched): 1" in out
    assert "i-0eeeeeeeeeeeeeeee" in out and "running" in out
    assert f"| {HUB} | us-gov-west-1 | i-0eeeeeeeeeeeeeeee | running | iis\\|edge |" in summary.read_text()
    assert not failed  # unmanaged instances don't change the exit code


def test_no_step_summary_without_the_env_var(env, monkeypatch):
    module, session, *_ = env
    opened = MagicMock()
    monkeypatch.setattr(module, "open", opened, raising=False)

    module.run(module.parse_args(["--dry-run"]), session)

    opened.assert_not_called()


def test_each_started_execution_gets_a_ledger_item(env):
    module, session, _, _, _, _, table = env

    module.run(module.parse_args(["--accounts", MEMBER]), session)

    items = [c.kwargs["Item"] for c in table.put_item.call_args_list]
    assert [i["account_id"] for i in items] == [HUB, MEMBER]
    assert all(i["generator_id"] == "patch_now" and i["execution_id"] == "exec-1" for i in items)
    assert all(i["outcome"] == "executed" and i["policy_id"] == "patch_now" for i in items)


def test_a_rerun_of_the_same_run_reuses_the_client_token(env):
    module, session, _, hub_ssm, _, _, _ = env

    module.run(module.parse_args(["--run-id", "42"]), session)
    module.run(module.parse_args(["--run-id", "42"]), session)
    module.run(module.parse_args(["--run-id", "43"]), session)

    first, second, other = (c.kwargs["ClientToken"] for c in hub_ssm.start_automation_execution.call_args_list)
    assert first == second != other


def test_a_failing_account_does_not_stop_the_others(env):
    module, session, sts, hub_ssm, _, _, _ = env
    sts.assume_role.side_effect = RuntimeError("AccessDenied")

    rows, failed = module.run(module.parse_args(["--accounts", MEMBER]), session)

    assert failed
    hub_ssm.start_automation_execution.assert_called_once()
    assert rows[-1][3].startswith("ERROR")


def test_the_token_follows_the_nodes_not_the_chunk_position(env):
    module, session, _, hub_ssm, _, _, _ = env
    pager = hub_ssm.get_paginator.return_value.paginate

    module.run(module.parse_args(["--run-id", "42"]), session)
    pager.return_value = [{"InstanceInformationList": [_node("i-0aaaaaaaaaaaaaaaa"), _node("i-09999999999999999")]}]
    module.run(module.parse_args(["--run-id", "42"]), session)
    pager.return_value = [{"InstanceInformationList": [_node("i-09999999999999999"), _node("i-0aaaaaaaaaaaaaaaa")]}]
    module.run(module.parse_args(["--run-id", "42"]), session)

    first, changed, reordered = (c.kwargs["ClientToken"] for c in hub_ssm.start_automation_execution.call_args_list)
    assert first != changed == reordered


def test_a_failed_start_does_not_skip_the_next_chunk(env):
    module, session, _, hub_ssm, _, _, _ = env
    hub_ssm.get_paginator.return_value.paginate.return_value = [
        {"InstanceInformationList": [_node(f"i-0{n:016x}") for n in range(51)]}]
    hub_ssm.start_automation_execution.side_effect = [RuntimeError("IdempotentParameterMismatch"),
                                                      {"AutomationExecutionId": "exec-2"}]

    rows, failed = module.run(module.parse_args([]), session)

    assert failed
    assert [r[3] for r in rows] == ["ERROR: IdempotentParameterMismatch", "exec-2"]


def test_a_retry_that_gets_the_same_execution_back_writes_no_second_ledger_row(env):
    module, session, _, _, _, _, table = env
    table.query.return_value = {"Items": [{"finding_id": "already"}]}

    module.run(module.parse_args(["--run-id", "42"]), session)

    table.put_item.assert_not_called()


def test_accounts_and_regions_are_deduplicated(load_module):
    module = load_module(SCRIPT)
    args = module.parse_args(["--accounts", f"{MEMBER}, {MEMBER}", "--regions", "us-gov-west-1,us-gov-west-1,us-east-1"])
    assert args.accounts == [MEMBER]
    assert args.regions == ["us-gov-west-1", "us-east-1"]
    assert module.parse_args(["--regions", "eusc-de-east-1"]).regions == ["eusc-de-east-1"]


@pytest.mark.parametrize("argv", [
    ["--kb-ids", "5070001"], ["--kb-ids", "KB1;rm"], ["--accounts", "12345"], ["--target-tag", "novalue"],
    ["--regions", "us-east-1;id"], ["--regions", "us-east-9"],
])
def test_bad_input_is_rejected(load_module, argv):
    module = load_module(SCRIPT)
    with pytest.raises(SystemExit):
        module.parse_args(argv)
