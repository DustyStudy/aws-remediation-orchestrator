"""Live test of the Wiz bridge and of patch now, on real Windows instances.

Runs against an examples/org-mode deployment that sets
enable_wiz_finding_bridge, wiz_finding_bridge (paths under "issue", and
member-a in ec2_target_account_ids) and patch_now_github_repository.

    python live_test_intake.py setup   --hub P --member-a P --member-b P
    python live_test_intake.py scan    ...   # once the instances are online in SSM; picks a missing KB
    python live_test_intake.py wiz     ...   # posts webhook deliveries
    python live_test_intake.py approve ...   # after the KB run: approves the patch run Wiz asked for
    python live_test_intake.py rotate  ...   # replaces the webhook token and waits out the cache
    python live_test_intake.py collect ...   # scans again, writes live-test-intake-evidence.json
    python live_test_intake.py cleanup ...

Between scan and approve, run .github/workflows/patch-now.yml: a dry run, the
KB with target_tag live-test=kb, a rerun of that run, and no KB with
target_tag live-test=baseline. The payloads are made up: they show the bridge
works once its paths are set, not what a Wiz tenant sends.
"""
import argparse
import http.client
import json
import secrets
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import live_test
import live_test_playbooks
from botocore.config import Config
from live_test import BPA_OFF, Account, ledger_entries, write_evidence
from live_test_gaps import if_exists
from live_test_playbooks import approval_links, decide, outputs, subscribe_queue

STATE = Path(__file__).with_name(".live-test-intake-state.json")
EVIDENCE = Path(__file__).with_name("live-test-intake-evidence.json")
NODE_ROLE = "live-test-windows-node"
CVE = "CVE-2026-105519"
OUTSIDE = SimpleNamespace(label="outside", id="999999999999")  # made up: in no onboarding list
PREFIX = "remediation-orchestrator"


def policies(hub):
    base = {"action_document_owner": "self", "nist_controls": [], "max_actions_per_hour": 100, "mode": "auto",
            "severity_threshold": None, "resource_type": "", "product": "", "description": "live_test_intake.py"}
    return [
        {**base, "match_id": "live-test-wiz-bucket", "match_field": "generator_id",
         "match_value": "wiz/Live test bucket", "action_document": f"{PREFIX}-S3PublicAccessRemediation"},
        # auto on purpose: a finding rerouted to a member must be forced to approval.
        {**base, "match_id": "live-test-wiz-cve", "match_field": "vulnerability_id", "match_value": CVE,
         "product": f"{hub.id}/default", "resource_type": "AwsEc2Instance",
         "action_document": f"{PREFIX}-PatchWindowsInstance"},
    ]


def node_role(account):
    iam = account.client("iam")
    iam.create_role(RoleName=NODE_ROLE, Description="live_test_intake.py Windows nodes.",
                    AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))
    iam.attach_role_policy(
        RoleName=NODE_ROLE, PolicyArn=f"arn:{account.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore")
    iam.create_instance_profile(InstanceProfileName=NODE_ROLE)
    iam.add_role_to_instance_profile(InstanceProfileName=NODE_ROLE, RoleName=NODE_ROLE)


def node_security_group(account):
    """No inbound, and only HTTP(S) outbound. The default group may allow nothing."""
    ec2 = account.client("ec2")
    vpc = ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    group = ec2.create_security_group(
        GroupName=NODE_ROLE, Description="live_test_intake.py Windows nodes.", VpcId=vpc)["GroupId"]
    RUN.setdefault("security_groups", {})[account.label] = group
    ec2.revoke_security_group_egress(GroupId=group, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.authorize_security_group_egress(GroupId=group, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        for port in (80, 443)])


def launch(account, name, tags, managed=True):
    ec2 = account.client("ec2")
    # The oldest image still offered, so that updates are missing.
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["Windows_Server-2022-English-Core-Base-*"]}])["Images"]
    image = min(images, key=lambda i: i["CreationDate"])
    profile = {"IamInstanceProfile": {"Name": NODE_ROLE}} if managed else {}
    instance = ec2.run_instances(
        ImageId=image["ImageId"], InstanceType="t3.medium", MinCount=1, MaxCount=1,
        MetadataOptions={"HttpTokens": "required"},
        SecurityGroupIds=[RUN["security_groups"][account.label]], **profile, TagSpecifications=[{
            "ResourceType": "instance",
            "Tags": [{"Key": k, "Value": v} for k, v in {"Name": f"orch-live-test-{name}", **tags}.items()]}],
    )["Instances"][0]["InstanceId"]
    RUN["nodes"][name] = {"id": instance, "account": account.label, "image": image["Name"]}
    print(f"launched {name} {instance} in {account.label} from {image['Name']}")


def setup(hub, a, _b):
    RUN["run_id"] = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    RUN["nodes"] = {}
    table = hub.session.resource("dynamodb").Table(outputs()["policy_table"])
    for item in policies(hub):
        table.put_item(Item=item)
    s3 = hub.client("s3")
    extra = {} if hub.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": hub.region}}
    s3.create_bucket(Bucket=hub.bucket("wiz"), **extra)
    s3.put_public_access_block(Bucket=hub.bucket("wiz"), PublicAccessBlockConfiguration=BPA_OFF)
    subscribe_queue(hub)
    for account in (hub, a):
        node_role(account)
        node_security_group(account)
    time.sleep(15)  # a new instance profile is not usable at once
    launch(hub, "baseline", {"live-test": "baseline"})
    launch(a, "kb", {"live-test": "kb"})
    launch(a, "denylisted", {"live-test": "kb", "do-not-remediate": "true"})
    launch(a, "unmanaged", {"live-test": "kb"}, managed=False)


def patch_states(account, instance):
    ssm = account.session.client("ssm", config=Config(retries={"mode": "adaptive", "max_attempts": 10}))  # a low API rate
    pages = ssm.get_paginator("describe_instance_patches").paginate(InstanceId=instance)
    return {p["KBId"]: {"title": p["Title"], "state": p["State"]} for page in pages for p in page["Patches"]}


def scan_nodes(accounts):
    """Scan (never install) both patch targets and return their patches by KB."""
    commands = []
    for name in ("baseline", "kb"):
        node = RUN["nodes"][name]
        ssm = accounts[node["account"]].client("ssm")
        commands.append((name, ssm, node["id"], ssm.send_command(
            InstanceIds=[node["id"]], DocumentName="AWS-RunPatchBaseline",
            Parameters={"Operation": ["Scan"]})["Command"]["CommandId"]))
    for name, ssm, instance, command in commands:
        time.sleep(3)
        status = "Pending"
        deadline = time.time() + 1200
        while status in ("Pending", "InProgress", "Delayed") and time.time() < deadline:
            time.sleep(10)
            status = ssm.get_command_invocation(CommandId=command, InstanceId=instance)["Status"]
        if status != "Success":
            raise SystemExit(f"patch scan of {name}: {status}")
    return {name: patch_states(accounts[RUN["nodes"][name]["account"]], RUN["nodes"][name]["id"])
            for name in ("baseline", "kb")}


def scan(hub, a, _b):
    RUN["patches_before"] = scan_nodes({x.label: x for x in (hub, a)})
    missing = {kb: p["title"] for kb, p in RUN["patches_before"]["kb"].items() if p["state"] == "Missing"}
    if not missing:
        raise SystemExit("nothing is missing on the kb node; the KB run would prove nothing")
    RUN["kb"] = min(missing, key=lambda kb: ".NET" not in missing[kb])  # the smaller download, if there is one
    print("missing:", missing)
    print("use this KB:", RUN["kb"])


def post(step, token, payload):
    url = urlsplit(live_wiz()["url"])
    connection = http.client.HTTPSConnection(url.netloc, timeout=40)
    try:
        connection.request("POST", f"/wiz-webhook/{token}", body=json.dumps(payload),
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        result = {"step": step, "http_status": response.status, "response": response.read().decode()[:200]}
    finally:
        connection.close()
    RUN.setdefault("deliveries", []).append(result)
    print(step, response.status)
    return response.status


def live_wiz():
    out = outputs()
    return {"url": out["wiz_webhook_url_base"], "secret_arn": out["wiz_webhook_secret_arn"]}


def token(hub):
    return hub.client("secretsmanager").get_secret_value(SecretId=live_wiz()["secret_arn"])["SecretString"]


def issue(name, title, severity="HIGH", cve=None, **entity):
    finding = {"id": f"live-test-{RUN['run_id']}-{name}", "name": title, "severity": severity, "entity": entity}
    return {"issue": {**finding, **({"cve": cve} if cve else {})}}


def wiz(hub, a, _b):
    secret = token(hub)
    bucket = {"id": f"arn:{hub.partition}:s3:::{hub.bucket('wiz')}"}
    kb = RUN["nodes"]["kb"]["id"]
    if post("wrong token", "0" * 40, issue("wrong-token", "Live test bucket", **bucket)) != 401:
        raise SystemExit("a wrong token was not refused")
    post("below the minimum severity", secret, issue("low", "Live test bucket", severity="LOW", **bucket))
    post("bucket named by ARN", secret, issue("bucket", "Live test bucket", **bucket))
    post("the same issue again", secret, issue("bucket", "Live test bucket", **bucket))
    post("CVE on a member instance, bare id", secret, issue(
        "cve", "Live test CVE (wiz-cve)", cve=CVE, id=kb, region=a.region, account=a.id))
    post("CVE on an instance in an account that is not listed", secret, issue(
        "cve-unlisted", "Live test CVE", cve=CVE, id=kb, region=a.region, account=OUTSIDE.id))
    RUN["wiz_findings"] = {name: f"wiz/live-test-{RUN['run_id']}-{name}"
                           for name in ("wrong-token", "low", "bucket", "cve", "cve-unlisted")}


def approve(hub, _a, _b):
    link = approval_links(hub, "wiz-cve")["approve"]
    status, body = decide.submit(link, hub.session.get_credentials().get_frozen_credentials())
    RUN["approval"] = {"http_status": status, "response": body[:200]}
    print(RUN["approval"])


def rotate(hub, _a, _b):
    old, new = token(hub), secrets.token_hex(20)
    hub.client("secretsmanager").put_secret_value(SecretId=live_wiz()["secret_arn"], SecretString=new)
    print("replaced the token; waiting six minutes for the function's five-minute cache")
    time.sleep(360)
    low = issue("rotated", "Live test bucket", severity="LOW", id="unused")
    post("the old token after rotation", old, low)
    post("the new token after rotation", new, low)


def automation(ssm, execution_id):
    execution = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
    return {"status": execution["AutomationExecutionStatus"], "document": execution["DocumentName"],
            "parameters": execution["Parameters"], "targets": execution.get("Targets"),
            "max_concurrency": execution.get("MaxConcurrency"), "failure": execution.get("FailureMessage"),
            "steps": {s["StepName"]: s["StepStatus"] for s in execution["StepExecutions"]}}


def patch_now_runs(accounts, table):
    by_id = {x.id: x for x in accounts.values()}
    rows, start = [], {}
    while True:
        page = table.scan(**start)
        rows += [i for i in page["Items"] if i.get("policy_id") == "patch_now"]
        if "LastEvaluatedKey" not in page:
            break
        start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}
    runs = []
    for row in rows:
        ssm = by_id[row["account_id"]].client("ssm")
        children = ssm.describe_automation_executions(
            Filters=[{"Key": "ParentExecutionId", "Values": [row["execution_id"]]}])["AutomationExecutionMetadataList"]
        runs.append({"ledger": row, "automation": automation(ssm, row["execution_id"]),
                     "nodes": [automation(ssm, c["AutomationExecutionId"]) for c in children]})
    return runs


def collect(hub, a, _b):
    accounts = {x.label: x for x in (hub, a)}
    out = outputs()
    hub_findings = hub.client("securityhub")
    results = {}
    for name, finding_id in RUN["wiz_findings"].items():
        imported = hub_findings.get_findings(
            Filters={"Id": [{"Value": finding_id, "Comparison": "EQUALS"}]})["Findings"]
        rows = ledger_entries(hub, out["ledger_table"], finding_id, wait_seconds=120 if imported else 0)
        results[name] = {"security_hub_findings": [
            {k: f.get(k) for k in ("GeneratorId", "AwsAccountId", "Severity", "Resources", "Vulnerabilities")}
            for f in imported], "ledger": rows}
        print(name, len(imported), [(r["policy_id"], r["outcome"], r.get("mode_forced_by")) for r in rows])
        for row in rows:
            if row.get("execution_id"):
                owner = next(x for x in accounts.values() if x.id == row["account_id"])
                results[name]["automation"] = {"ran_in": owner.label, **automation(owner.client("ssm"), row["execution_id"])}
    runs = patch_now_runs(accounts, hub.session.resource("dynamodb").Table(out["ledger_table"]))
    for run in runs:
        print("patch now", run["ledger"]["account_id"], run["automation"]["status"], [n["steps"] for n in run["nodes"]])
    after = scan_nodes(accounts)
    evidence = {
        "run_id": RUN["run_id"], "accounts": {x.label: x.id for x in accounts.values()}, "nodes": RUN["nodes"],
        "kb": RUN["kb"], "deliveries": RUN["deliveries"], "approval": RUN.get("approval"), "wiz_findings": results,
        "patch_now": runs, "bucket_block_public_access": hub.client("s3").get_public_access_block(
            Bucket=hub.bucket("wiz"))["PublicAccessBlockConfiguration"],
        "patches": {name: {kb: {"title": p["title"], "before": before, "after": p["state"]}
                           for kb, p in after[name].items()
                           if (before := RUN["patches_before"][name].get(kb, {}).get("state")) != p["state"]}
                    for name in after},
    }
    write_evidence(EVIDENCE, evidence, {**accounts, OUTSIDE.label: OUTSIDE})


def cleanup(hub, a, _b):
    accounts = {x.label: x for x in (hub, a)}
    table = hub.session.resource("dynamodb").Table(outputs()["policy_table"])
    for item in policies(hub):
        table.delete_item(Key={"match_id": item["match_id"]})
    securityhub = hub.client("securityhub")
    for finding_id in RUN.get("wiz_findings", {}).values():
        product = f"arn:{hub.partition}:securityhub:{hub.region}:{hub.id}:product/{hub.id}/default"
        securityhub.batch_update_findings(
            FindingIdentifiers=[{"Id": finding_id, "ProductArn": product}],
            Workflow={"Status": "RESOLVED"}, Note={"Text": "live test cleanup", "UpdatedBy": "live_test_intake.py"})
    for account in accounts.values():
        ids = [n["id"] for n in RUN.get("nodes", {}).values() if n["account"] == account.label]
        if ids:
            account.client("ec2").terminate_instances(InstanceIds=ids)
            account.client("ec2").get_waiter("instance_terminated").wait(InstanceIds=ids)
        if account.label in RUN.get("security_groups", {}):
            if_exists(account.client("ec2").delete_security_group, GroupId=RUN["security_groups"][account.label])
        iam = account.client("iam")
        if_exists(iam.remove_role_from_instance_profile, InstanceProfileName=NODE_ROLE, RoleName=NODE_ROLE)
        if_exists(iam.delete_instance_profile, InstanceProfileName=NODE_ROLE)
        if_exists(iam.detach_role_policy, RoleName=NODE_ROLE,
                  PolicyArn=f"arn:{account.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore")
        if_exists(iam.delete_role, RoleName=NODE_ROLE)
    if_exists(hub.client("s3").delete_bucket, Bucket=hub.bucket("wiz"))
    if "subscription" in RUN:
        if_exists(hub.client("sns").unsubscribe, SubscriptionArn=RUN["subscription"])
        if_exists(hub.client("sqs").delete_queue, QueueUrl=RUN["queue_url"])
    RUN.clear()
    print("deleted the instances, roles, bucket, policies and queue; resolved the findings")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("stage", choices=["setup", "scan", "wiz", "approve", "rotate", "collect", "cleanup"])
    parser.add_argument("--hub", required=True, help="profile for the hub account")
    parser.add_argument("--member-a", required=True, help="profile for the first member account")
    parser.add_argument("--member-b", required=True, help="profile for the second member account")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    RUN = json.loads(STATE.read_text()) if STATE.exists() else {}
    live_test.RUN = live_test_playbooks.RUN = RUN  # the shared helpers record into it
    try:
        globals()[args.stage](
            Account("hub", args.hub, args.region),
            Account("member-a", args.member_a, args.region),
            Account("member-b", args.member_b, args.region),
        )
    finally:
        STATE.write_text(json.dumps(RUN, indent=2))
