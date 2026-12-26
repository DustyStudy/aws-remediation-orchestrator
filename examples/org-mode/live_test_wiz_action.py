"""Live test of the Wiz response action, without Wiz.

Runs the real scripts/wiz-response-action/send_to_orchestrator.py against an
examples/org-mode deployment, with a small stand-in for the `wiz` package
that exists only inside Wiz Outpost Lite, then checks what the orchestrator
did with each handoff.

    python live_test_wiz_action.py setup   --hub P --member-a P [--management P]
    python live_test_wiz_action.py send    ...   # runs the action on every target
    python live_test_wiz_action.py collect ...   # PASS/FAIL per check, writes live-test-wiz-action-evidence.json
    python live_test_wiz_action.py cleanup ...

The action runs as a role whose only permission is
securityhub:BatchImportFindings, like the role Wiz's module creates. This
proves everything from the action's import to the ledger. It does NOT prove
what a real Wiz tenant passes: the context, its arguments and the logger are
made up from public examples.

--management is for organizations whose SCPs deny IAM users in member
accounts: a service-managed StackSet from that profile then creates the
user, as in live_test_playbooks.py. Pass it to cleanup too.
"""
import argparse
import importlib.util
import json
import re
import sys
import time
import types
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import boto3
import live_test
from botocore.exceptions import ClientError
from live_test import (
    BPA_OFF,
    OPEN_RULES,
    Account,
    finding_results,
    resolve_findings,
    write_evidence,
)
from live_test_gaps import if_exists
from live_test_playbooks import (
    STACK_SET,
    outputs,
    stack_set_targets,
    wait_for_stack_set,
)

STATE = Path(__file__).with_name(".live-test-wiz-action-state.json")
EVIDENCE = Path(__file__).with_name("live-test-wiz-action-evidence.json")
ACTION = Path(__file__).parents[2] / "scripts" / "wiz-response-action" / "send_to_orchestrator.py"
ACTION_NAME = "live-test"
ROLE = "live-test-wiz-action"
USER = "live-test-wiz-action-user"
INSTANCE = "i-0123456789abcdef0"  # made up: its rule is dry_run, so nothing has to exist
PREFIX = "remediation-orchestrator"
# target: (ASFF resource type, policy mode, playbook, expected ledger outcome)
TARGETS = {
    "hub-bucket": ("AwsS3Bucket", "auto", "S3PublicAccessRemediation", "executed"),
    "member-bucket": ("AwsS3Bucket", "auto", "S3PublicAccessRemediation", "executed"),
    "tagged-bucket": ("AwsS3Bucket", "auto", "S3PublicAccessRemediation", "blocked"),
    "security-group": ("AwsEc2SecurityGroup", "auto", "RevokeOpenSshRdpIngress", "executed"),
    "user": ("AwsIamUser", "auto", "DeactivateStaleAccessKeys", "executed"),
    "instance": ("AwsEc2Instance", "dry_run", "IsolateCompromisedInstance", "dry_run"),
}
# What RevokeOpenSshRdpIngress leaves of OPEN_RULES with the default open_ingress_revoke_ports.
RULES_KEPT = ["22 from 10.0.0.0/8", "443 from 0.0.0.0/0"]


def policies():
    # auto is acceptable only because every target is created by this test and
    # these rules match only the live-test action name; cleanup deletes them.
    base = {"match_field": "generator_id", "match_value": f"wiz/action/{ACTION_NAME}", "action_document_owner": "self",
            "nist_controls": [], "max_actions_per_hour": 100, "severity_threshold": None, "product": "",
            "description": "live_test_wiz_action.py"}
    return [{**base, "match_id": f"live-test-wiz-action-{resource_type}", "resource_type": resource_type,
             "mode": mode, "action_document": f"{PREFIX}-{document}"}
            for resource_type, mode, document in sorted({target[:3] for target in TARGETS.values()})]


def targets(hub, a):
    """Target name: (owning account, ARN). Needs the security group setup made."""
    ec2 = f"arn:{a.partition}:ec2:{a.region}:{a.id}"
    return {
        "hub-bucket": (hub, f"arn:{hub.partition}:s3:::{hub.bucket('wiz-action')}"),
        "member-bucket": (a, f"arn:{a.partition}:s3:::{a.bucket('wiz-action')}"),
        "tagged-bucket": (a, f"arn:{a.partition}:s3:::{a.bucket('wiz-action-tagged')}"),
        "security-group": (a, f"{ec2}:security-group/{RUN['security_group']}"),
        "user": (a, f"arn:{a.partition}:iam::{a.id}:user/{USER}"),
        "instance": (a, f"{ec2}:instance/{INSTANCE}"),
    }


def create_user(management, a):
    if management:
        cloudformation = management.client("cloudformation")
        cloudformation.create_stack_set(
            StackSetName=STACK_SET, Description="live_test_wiz_action.py target. Delete after the run.",
            TemplateBody=json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
                "User": {"Type": "AWS::IAM::User", "Properties": {"UserName": USER}}}}),
            Capabilities=["CAPABILITY_NAMED_IAM"], PermissionModel="SERVICE_MANAGED",
            AutoDeployment={"Enabled": False})
        RUN["stack_set"] = True
        wait_for_stack_set(cloudformation, cloudformation.create_stack_instances(
            StackSetName=STACK_SET, DeploymentTargets=stack_set_targets(management, a),
            Regions=[a.region])["OperationId"])
    else:
        a.client("iam").create_user(UserName=USER)
        RUN["user"] = USER
    print(f"created user {USER} in {a.label}, with no access keys")


def delete_stack_set(management, a):
    cloudformation = management.client("cloudformation")
    # None if setup stopped before creating one, or an earlier cleanup deleted it.
    if cloudformation.list_stack_instances(StackSetName=STACK_SET)["Summaries"]:
        wait_for_stack_set(cloudformation, cloudformation.delete_stack_instances(
            StackSetName=STACK_SET, DeploymentTargets=stack_set_targets(management, a),
            Regions=[a.region], RetainStacks=False)["OperationId"])
    cloudformation.delete_stack_set(StackSetName=STACK_SET)
    del RUN["stack_set"]  # a cleanup that fails later can be rerun


def setup(hub, a, management):
    RUN["run_id"] = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    table = hub.session.resource("dynamodb").Table(outputs()["policy_table"])
    for item in policies():
        table.put_item(Item=item)
    # Every id is recorded as soon as it exists, so cleanup works after a partial setup.
    for account in (hub, a):
        iam = account.client("iam")
        iam.create_role(
            RoleName=ROLE, Description="live_test_wiz_action.py: what the Wiz response action runs as.",
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"AWS": f"arn:{account.partition}:iam::{account.id}:root"},
                "Action": "sts:AssumeRole"}]}))
        RUN.setdefault("roles", []).append(account.label)
        # The one permission the action's README asks for.
        iam.put_role_policy(RoleName=ROLE, PolicyName="import-findings", PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "securityhub:BatchImportFindings", "Resource": "*"}]}))
        print(f"created role {ROLE} in {account.label}")
    for account, suffix in ((hub, "wiz-action"), (a, "wiz-action"), (a, "wiz-action-tagged")):
        s3 = account.client("s3")
        name = account.bucket(suffix)
        extra = {} if account.region == "us-east-1" else {
            "CreateBucketConfiguration": {"LocationConstraint": account.region}}
        s3.create_bucket(Bucket=name, **extra)
        RUN.setdefault("buckets", []).append([account.label, name])
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=BPA_OFF)
        if suffix == "wiz-action-tagged":
            s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "do-not-remediate", "Value": "true"}]})
        print(f"created {name} with Block Public Access off")
    ec2 = a.client("ec2")
    RUN["security_group"] = ec2.create_security_group(
        GroupName=f"live-test-wiz-action-{RUN['run_id']}", VpcId=ec2.describe_vpcs()["Vpcs"][0]["VpcId"],
        Description="live_test_wiz_action.py target. Attached to nothing.")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=RUN["security_group"], IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}
        for port, cidr in OPEN_RULES])
    print(f"created {RUN['security_group']} in {a.label} with {OPEN_RULES}")
    create_user(management, a)


def load_action(region):
    """The real action file, and the fields of its log calls. Only the `wiz` package is a stand-in."""
    log = []
    sys.modules["wiz"] = types.ModuleType("wiz")
    for name, attribute, value in (
            ("context", "AwsRemediationContext", SimpleNamespace),
            ("models", "TargetRemediationArgs", SimpleNamespace),
            ("logger", "logger", SimpleNamespace(info=lambda _message, **fields: log.append(fields))),
            ("safe_remediate", "remediate_and_log_error", lambda function: None)):
        sys.modules[f"wiz.{name}"] = module = types.ModuleType(f"wiz.{name}")
        setattr(module, attribute, value)
    spec = importlib.util.spec_from_file_location("send_to_orchestrator", ACTION)
    action = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(action)
    action.ORCHESTRATOR_REGION, action.ACTION_NAME = region, ACTION_NAME  # what an operator edits before upload
    return action, log


def action_session(account):
    """A session as the test role, like the one Outpost Lite hands the action. It has no default region."""
    role = f"arn:{account.partition}:iam::{account.id}:role/{ROLE}"
    deadline = time.time() + 120
    while True:
        try:
            credentials = account.client("sts").assume_role(RoleArn=role, RoleSessionName=ROLE)["Credentials"]
            break
        except ClientError as error:  # a new role is not assumable at once
            if error.response["Error"]["Code"] != "AccessDenied" or time.time() > deadline:
                raise
            time.sleep(10)
    return boto3.Session(aws_access_key_id=credentials["AccessKeyId"],
                         aws_secret_access_key=credentials["SecretAccessKey"],
                         aws_session_token=credentials["SessionToken"])


def run_action(action, log, session, arn, region):
    """Run the action on one resource and return the finding id it logged."""
    log.clear()
    action.remediate(SimpleNamespace(
        get_session=lambda: session, get_remediation_args=lambda: SimpleNamespace(
            providerUniqueId=arn, name=re.split("[:/]", arn)[-1], region=region)))
    return log[-1]["finding_id"]


def send(hub, a, _management):
    # The action mints a new finding id on every run, so resolve an earlier send's findings before losing their ids.
    resolve_findings({x.label: x for x in (hub, a)}, "live_test_wiz_action.py")
    RUN["findings"] = {}
    action, log = load_action(hub.region)
    sessions = {x.label: action_session(x) for x in (hub, a)}
    handoffs = targets(hub, a)
    elsewhere = next(r for r in a.session.get_available_regions("s3", partition_name=a.partition) if r != a.region)
    # Each of these must raise before the import. They run first, so a miss stops the test early.
    RUN["refusals"] = {}
    for name, account, arn, region in (
            ("bucket in another region", a, handoffs["member-bucket"][1], elsewhere),
            ("member security group run in the hub", hub, handoffs["security-group"][1], a.region),
            ("unsupported resource (an IAM role)", a, f"arn:{a.partition}:iam::{a.id}:role/{ROLE}", a.region)):
        try:
            finding_id = run_action(action, log, sessions[account.label], arn, region)
        except ValueError as error:
            RUN["refusals"][name] = str(error)
            print(f"refused {name}: {error}")
        else:
            # Recorded so cleanup resolves it: the action imports into the account it runs in.
            RUN["findings"][f"not refused: {name}"] = {"id": finding_id, "account": account.label}
            raise SystemExit(f"NOT REFUSED: {name}. The action imported {finding_id} for {arn}")
    for name, (account, arn) in handoffs.items():
        finding_id = run_action(action, log, sessions[account.label], arn, account.region)
        RUN["findings"][name] = {"id": finding_id, "account": account.label}
        print(f"handed off {name} in {account.label}: {finding_id}")


def collect(hub, a, _management):
    accounts = {x.label: x for x in (hub, a)}
    results = finding_results(hub, accounts, outputs()["ledger_table"])

    def block_public_access(account, suffix):
        return account.client("s3").get_public_access_block(
            Bucket=account.bucket(suffix))["PublicAccessBlockConfiguration"]

    group = a.client("ec2").describe_security_groups(GroupIds=[RUN["security_group"]])["SecurityGroups"][0]
    state_after = {
        "hub_bucket_block_public_access": block_public_access(hub, "wiz-action"),
        "member_bucket_block_public_access": block_public_access(a, "wiz-action"),
        "tagged_bucket_block_public_access": block_public_access(a, "wiz-action-tagged"),
        "security_group_rules_before": [f"{port} from {cidr}" for port, cidr in OPEN_RULES],
        "security_group_rules_after": sorted(
            f"{p['FromPort']} from {r['CidrIp']}" for p in group["IpPermissions"] for r in p["IpRanges"]),
    }

    # Without this, a send that stopped at a refusal could pass on an earlier send's state.
    checks = {"send: three refusals recorded": len(RUN.get("refusals") or {}) == 3}
    for name, (account, _arn) in targets(hub, a).items():
        rows = results.get(name, {}).get("ledger", [])
        expected = TARGETS[name][3]
        checks[f"{name}: one ledger row, {expected}"] = [r["outcome"] for r in rows] == [expected]
        checks[f"{name}: recorded for the target account, not rerouted, mode not forced"] = bool(rows) and all(
            r["account_id"] == account.id and "rerouted_from_account_id" not in r and "mode_forced_by" not in r
            for r in rows)
    blocked = results.get("tagged-bucket", {}).get("ledger", [])
    checks["tagged-bucket: blocked by the do-not-remediate tag"] = bool(blocked) and all(
        r["guardrail_reason"] == "resource_tagged_do_not_remediate" for r in blocked)
    bpa_on = dict.fromkeys(BPA_OFF, True)
    checks["hub-bucket: Block Public Access is on"] = state_after["hub_bucket_block_public_access"] == bpa_on
    checks["member-bucket: Block Public Access is on"] = state_after["member_bucket_block_public_access"] == bpa_on
    checks["tagged-bucket: Block Public Access is still off"] = (
        state_after["tagged_bucket_block_public_access"] == BPA_OFF)
    checks[f"security-group: only {RULES_KEPT} are left"] = state_after["security_group_rules_after"] == RULES_KEPT
    for check, passed in checks.items():
        print("PASS" if passed else "FAIL", check)

    evidence = {"run_id": RUN["run_id"], "accounts": {x.label: x.id for x in accounts.values()},
                "findings": results, "refusals": RUN.get("refusals"), "resource_state_after": state_after,
                "checks": checks}
    write_evidence(EVIDENCE, evidence, accounts)  # also when a check failed
    failed = [check for check, passed in checks.items() if not passed]
    if failed:
        raise SystemExit(f"{len(failed)} of {len(checks)} checks failed")
    print(f"all {len(checks)} checks passed")


def cleanup(hub, a, management):
    """Safe to run again after any failure. Deletes only what setup recorded, and this script's policies."""
    accounts = {x.label: x for x in (hub, a)}
    table = hub.session.resource("dynamodb").Table(outputs()["policy_table"])
    for item in policies():  # first: these are the auto rules
        table.delete_item(Key={"match_id": item["match_id"]})
    resolve_findings(accounts, "live_test_wiz_action.py")
    for label, name in RUN.get("buckets", []):
        if_exists(accounts[label].client("s3").delete_bucket, Bucket=name)
    if "security_group" in RUN:
        if_exists(a.client("ec2").delete_security_group, GroupId=RUN["security_group"])
    if "user" in RUN:
        if_exists(a.client("iam").delete_user, UserName=RUN["user"])
    if "stack_set" in RUN:
        delete_stack_set(management, a)
    for label in RUN.get("roles", []):
        iam = accounts[label].client("iam")
        if_exists(iam.delete_role_policy, RoleName=ROLE, PolicyName="import-findings")
        if_exists(iam.delete_role, RoleName=ROLE)
    RUN.clear()
    RUN["findings"] = {}  # the next setup starts clean
    print("deleted the policies, buckets, security group, user and roles; resolved the findings")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("stage", choices=["setup", "send", "collect", "cleanup"])
    parser.add_argument("--hub", required=True, help="profile for the hub account")
    parser.add_argument("--member-a", required=True, help="profile for a member account")
    parser.add_argument("--management", help="profile for the organization management account; see above")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    RUN = json.loads(STATE.read_text()) if STATE.exists() else {"findings": {}}
    live_test.RUN = RUN  # finding_results and resolve_findings read it
    if args.stage == "cleanup" and "stack_set" in RUN and not args.management:
        parser.error("setup used --management, so cleanup needs it too")
    try:
        globals()[args.stage](
            Account("hub", args.hub, args.region),
            Account("member-a", args.member_a, args.region),
            Account("management", args.management, args.region).session if args.management else None,
        )
    finally:
        STATE.write_text(json.dumps(RUN, indent=2))
