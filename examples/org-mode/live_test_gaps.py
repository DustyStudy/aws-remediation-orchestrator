"""Live test of the main gaps runs 1 to 9 left open.

Runs against the same examples/org-mode deployment as live_test.py:

* scoped     an approver role holding only execute-api:Invoke on
             approval_invoke_arn: refused other calls, and a reserved
             decision that only the same role session can retry; a role
             without the grant is refused
* findings   the review fixes F32 to F34, the do-not-remediate tag on an IAM
             role, region_not_served and account_not_onboarded
* events     one BatchImportFindings call of 12 findings, to count findings
             per event
* timeout    seven findings waiting for approval in one execution that hits
             its time limit

    python live_test_gaps.py setup    --hub P --member-a P --member-b P
    python live_test_gaps.py scoped   ...
    python live_test_gaps.py findings ...
    python live_test_gaps.py events   ...
    python live_test_gaps.py timeout  ...   # changes the state machine's time limit, then restores it
    python live_test_gaps.py collect  ...   # writes live-test-gaps-evidence.json, with metered Lambda usage
    python live_test_gaps.py cleanup  ...

The deployment needs external_ssm_document_arns from terraform.tfvars.example
and approval_timeout_seconds of at least 900: scoped waits for IAM changes to
apply while its request is open. setup adds its policies to the registry table
and cleanup removes them. Run findings, events and timeout once per setup.
cleanup can be rerun, also after a stage that failed or was killed.

Two guardrails are reached by starting the execution directly, with an event
shaped like Security Hub's: a finding from another region needs cross-region
aggregation, and one from another account needs an account outside the test.
"""
import argparse
import json
import re
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import boto3
import live_test
import live_test_playbooks
from botocore.credentials import ReadOnlyCredentials
from botocore.exceptions import ClientError
from live_test import (
    BPA_OFF,
    VICTIM_ROLE,
    Account,
    finding_results,
    ledger_entries,
    resolve_findings,
    s3_resource,
    write_evidence,
)
from live_test_approval import (
    CALLBACK_ROLE,
    FAULT_POLICY,
    PROPAGATION_SECONDS,
    pending_item,
    timeline,
)
from live_test_playbooks import approval_links, outputs, subscribe_queue

sys.path.insert(0, str(Path(__file__).parents[2] / "scripts"))
import decide as decide_script

STATE = Path(__file__).with_name(".live-test-gaps-state.json")
EVIDENCE = Path(__file__).with_name("live-test-gaps-evidence.json")
APPROVER_ROLE = "live-test-approver"
NO_GRANT_ROLE = "live-test-no-grant"
TAGGED_ROLE = "live-test-tagged-role"
EXTERNAL_DOCUMENT = "orch-live-test-S3PublicAccessRemediation"
S3_DOCUMENT = "remediation-orchestrator-S3PublicAccessRemediation"
BUCKETS = ("bare", "bare-tagged", "by-arn")
OUTSIDE = SimpleNamespace(label="outside", id="999999999999")  # made up: in no onboarding list
EVENT_COUNT = 12
WAITING = 7  # the Map runs five at a time, so two never start


def policies(hub):
    base = {"match_field": "generator_id", "action_document_owner": "self", "nist_controls": [],
            "max_actions_per_hour": 100, "severity_threshold": None, "resource_type": "", "product": "",
            "description": "live_test_gaps.py"}
    own_arn = f"arn:{hub.partition}:ssm:{hub.region}:{hub.id}:document/{S3_DOCUMENT}"
    return [
        {**base, "match_id": f"live-test-{name}", "match_value": f"live-test/{name}", "mode": mode,
         "action_document": document}
        for name, mode, document in (
            ("gap-approval", "approval_required", "remediation-orchestrator-RevokeRoleSessions"),
            ("gap-s3-name", "auto", S3_DOCUMENT),
            ("gap-s3-arn", "auto", own_arn),
            ("gap-external", "auto", EXTERNAL_DOCUMENT),
            ("gap-events", "dry_run", ""),
        )]


def trust(principal):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})


def setup(hub, a, _b):
    RUN["run_id"] = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    RUN["started"] = datetime.now(UTC).isoformat()
    table = hub.session.resource("dynamodb").Table(outputs()["policy_table"])
    for item in policies(hub):
        table.put_item(Item=item)
    for role in (APPROVER_ROLE, NO_GRANT_ROLE):
        hub.client("iam").create_role(
            RoleName=role, Description="live_test_gaps.py approver test.",
            AssumeRolePolicyDocument=trust({"AWS": f"arn:{hub.partition}:iam::{hub.id}:root"}))
    # No AccountId parameter: SSM rejects the call if the orchestrator sends one.
    hub.client("ssm").create_document(
        Name=EXTERNAL_DOCUMENT, DocumentType="Automation", DocumentFormat="JSON", Content=json.dumps({
            "schemaVersion": "0.3", "description": "live_test_gaps.py: changes nothing.",
            "parameters": {"ResourceArn": {"type": "String"}, "FindingId": {"type": "String"}},
            "mainSteps": [{"name": "Nothing", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}]}))
    iam = a.client("iam")
    iam.create_role(RoleName=VICTIM_ROLE, Description="live_test_gaps.py target. No permissions.",
                    AssumeRolePolicyDocument=trust({"Service": "ec2.amazonaws.com"}))
    iam.create_role(RoleName=TAGGED_ROLE, Description="live_test_gaps.py denylisted target. No permissions.",
                    AssumeRolePolicyDocument=trust({"Service": "ec2.amazonaws.com"}),
                    Tags=[{"Key": "do-not-remediate", "Value": "true"}])
    s3 = a.client("s3")
    extra = {} if a.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": a.region}}
    for suffix in BUCKETS:
        s3.create_bucket(Bucket=a.bucket(suffix), **extra)
        s3.put_public_access_block(Bucket=a.bucket(suffix), PublicAccessBlockConfiguration=BPA_OFF)
    s3.put_bucket_tagging(Bucket=a.bucket("bare-tagged"),
                          Tagging={"TagSet": [{"Key": "do-not-remediate", "Value": "true"}]})
    subscribe_queue(hub)


def role_resource(a, role):
    return {"Type": "AwsIamAccessKey", "Id": "AWS::IAM::AccessKey:ASIALIVETESTEXAMPLE", "Region": a.region,
            "Details": {"AwsIamAccessKey": {"PrincipalType": "AssumedRole", "PrincipalName": role}}}


def approver(hub, session_name, role=APPROVER_ROLE):
    credentials = hub.client("sts").assume_role(
        RoleArn=f"arn:{hub.partition}:iam::{hub.id}:role/{role}",RoleSessionName=session_name)["Credentials"]
    return ReadOnlyCredentials(credentials["AccessKeyId"], credentials["SecretAccessKey"], credentials["SessionToken"])


def error_code(call, **kwargs):
    try:
        call(**kwargs)
    except ClientError as error:
        return error.response["Error"]["Code"]
    return "ALLOWED"


def scoped(hub, a, _b):
    iam = hub.client("iam")
    out = outputs()
    iam.put_role_policy(RoleName=APPROVER_ROLE, PolicyName="approve", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "execute-api:Invoke", "Resource": out["approval_invoke_arn"]}]}))
    name = f"scoped-approver-{datetime.now(UTC):%H%M%S}"  # a rerun needs a request of its own
    a.import_finding(name, "live-test/gap-approval", f"Live test: scoped approver ({name})", role_resource(a, VICTIM_ROLE))
    links = approval_links(hub, name)
    approval_id = re.search(r"approval_id=([0-9a-f]+)", links["approve"]).group(1)
    RUN["scoped"] = {"finding": name, "steps": []}

    def submit(step, credentials, link=links["approve"]):
        status, body = decide_script.submit(link, credentials)
        RUN["scoped"]["steps"].append({"step": step, "http_status": status, "response": body[:200],
                                       "at": datetime.now(UTC).isoformat(),
                                       "pending_request": pending_item(hub, approval_id)})
        print(step, status, body[:80])
        return status, body

    first, second = approver(hub, "approver-one"), approver(hub, "approver-two")
    # IAM's refusal says "Forbidden"; the callback has its own 403 for a bad signature.
    if "Forbidden" not in submit("Approve from a role without the grant", approver(hub, "no-grant", NO_GRANT_ROLE))[1]:
        raise SystemExit("a role without the grant was not refused by IAM")
    # A new grant took over two minutes to apply. A tampered link shows when it does, and decides nothing.
    tampered = links["approve"].replace("sig=", "sig=0")
    deadline = time.time() + 420
    while "Forbidden" in submit("a tampered link from the granted role", first, tampered)[1]:
        if time.time() > deadline:
            raise SystemExit("the grant did not take effect within seven minutes")
        time.sleep(15)

    try:
        iam.put_role_policy(RoleName=CALLBACK_ROLE, PolicyName=FAULT_POLICY, PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": "states:SendTaskSuccess", "Resource": "*"}]}))
        time.sleep(PROPAGATION_SECONDS)
        status, _ = submit("Approve with the grant, delivery blocked", first)
        if status != 503:
            raise SystemExit(f"expected a reserved, undelivered decision (503), got {status}")
        if submit("the same Approve from another session of the role", second)[0] != 409:
            raise SystemExit("a second session was not refused")
    finally:
        iam.delete_role_policy(RoleName=CALLBACK_ROLE, PolicyName=FAULT_POLICY)

    session = boto3.Session(aws_access_key_id=first.access_key, aws_secret_access_key=first.secret_key,
                            aws_session_token=first.token, region_name=hub.region)
    RUN["scoped"]["other_calls"] = {
        "dynamodb:Scan on the ledger": error_code(
            session.client("dynamodb").scan, TableName=out["ledger_table"], Limit=1),
        "states:ListExecutions": error_code(
            session.client("stepfunctions").list_executions, stateMachineArn=out["state_machine_arn"]),
        "ssm:GetParameter on the circuit breaker": error_code(
            session.client("ssm").get_parameter, Name=out["circuit_breaker_param"]),
    }
    print(RUN["scoped"]["other_calls"])

    deadline = time.time() + 420  # a removed deny kept applying for over four minutes in run 4
    while submit("the same Approve retried by the reserving session", first)[0] != 200:
        if time.time() > deadline:
            raise SystemExit("the approval was not delivered within seven minutes")
        time.sleep(15)


def raw_finding(owner, name, generator, resource, account_id=None, region=None):
    account_id, region = account_id or owner.id, region or owner.region
    return {
        "SchemaVersion": "2018-10-08", "Id": f"live-test/{RUN['run_id']}/{name}",
        "ProductArn": f"arn:{owner.partition}:securityhub:{region}:{account_id}:product/{account_id}/default",
        "GeneratorId": generator, "AwsAccountId": account_id, "Region": region, "Title": f"Live test ({name})",
        "Types": ["Software and Configuration Checks"], "Severity": {"Label": "HIGH"},
        "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"}, "Resources": [resource]}


def start(hub, name, raw):
    event_id = f"live-test-{RUN['run_id']}-{name}"
    arn = hub.client("stepfunctions").start_execution(
        stateMachineArn=outputs()["state_machine_arn"], name=event_id, input=json.dumps({
            "id": event_id, "source": "aws.securityhub", "detail-type": "Security Hub Findings - Imported",
            "account": hub.id, "region": hub.region, "detail": {"findings": raw}}))["executionArn"]
    RUN.setdefault("direct", {})[name] = {"execution_arn": arn, "finding_ids": [f["Id"] for f in raw]}
    print(f"started {name}")
    return arn


def findings(hub, a, _b):
    for suffix in ("bare", "bare-tagged"):  # F32: a bare name of type Other, as Wiz sends it
        a.import_finding(f"f32-{suffix}", "live-test/gap-s3-name", "Live test: bare bucket name",
                         {"Type": "Other", "Id": a.bucket(suffix)})
    a.import_finding("f33-own-document-arn", "live-test/gap-s3-arn", "Live test: own document named by ARN",
                     s3_resource(a, a.bucket("by-arn")))
    hub.import_finding("f33-external-suffix", "live-test/gap-external", "Live test: external document",
                       {"Type": "Other", "Id": "live-test-nothing"})
    a.import_finding("tagged-principal", "live-test/gap-approval", "Live test: tagged role's credentials",
                     role_resource(a, TAGGED_ROLE))
    a.import_finding("tagged-role-resource", "live-test/gap-approval", "Live test: tagged role as the resource",
                     {"Type": "AwsIamRole", "Id": f"arn:{a.partition}:iam::{a.id}:role/{TAGGED_ROLE}"})

    bucket = s3_resource(a, a.bucket("bare-tagged"))
    pair = ("us-gov-west-1", "us-gov-east-1") if hub.partition == "aws-us-gov" else ("us-west-2", "us-east-1")
    other_region = next(region for region in pair if region != hub.region)
    start(hub, "region-not-served",
          [raw_finding(a, "region-not-served", "live-test/gap-s3-name", bucket, region=other_region)])
    start(hub, "account-not-onboarded",
          [raw_finding(a, "account-not-onboarded", "live-test/gap-s3-name", bucket, account_id=OUTSIDE.id)])

    # F34 is a check inside the playbook, so start the playbook itself.
    RUN["f34"] = hub.client("ssm").start_automation_execution(
        DocumentName="remediation-orchestrator-DeactivateStaleAccessKeys",
        Parameters={"ResourceArn": [f"arn::iam::{hub.id}:user/live-test-no-such-user"]})["AutomationExecutionId"]


def events(_hub, a, _b):
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    batch = []
    for n in range(EVENT_COUNT):
        finding = raw_finding(a, f"event-{n}", "live-test/gap-events", {"Type": "Other", "Id": f"live-test-event-{n}"})
        for set_by_security_hub in ("Region", "RecordState", "Workflow"):
            del finding[set_by_security_hub]
        batch.append({**finding, "Description": "live_test_gaps.py", "CreatedAt": now, "UpdatedAt": now})
        RUN["findings"][f"event-{n}"] = {"id": finding["Id"], "account": a.label}
    response = a.client("securityhub").batch_import_findings(Findings=batch)
    assert response["SuccessCount"] == EVENT_COUNT, response
    print(f"imported {EVENT_COUNT} findings in one call")


def set_time_limit(hub, seconds):
    sfn = hub.client("stepfunctions")
    arn = outputs()["state_machine_arn"]
    definition = json.loads(sfn.describe_state_machine(stateMachineArn=arn)["definition"])
    if definition["TimeoutSeconds"] != seconds:
        sfn.update_state_machine(stateMachineArn=arn, definition=json.dumps({**definition, "TimeoutSeconds": seconds}))
    return definition["TimeoutSeconds"]


def timeout(hub, a, _b):
    sfn = hub.client("stepfunctions")
    if "original_time_limit" not in RUN:  # saved before the change, so cleanup can restore it after a kill
        definition = sfn.describe_state_machine(stateMachineArn=outputs()["state_machine_arn"])["definition"]
        RUN["original_time_limit"] = json.loads(definition)["TimeoutSeconds"]
        STATE.write_text(json.dumps(RUN, indent=2))
    try:
        set_time_limit(hub, 120)
        time.sleep(PROPAGATION_SECONDS)
        execution = start(hub, "timeout", [
            raw_finding(a, f"waiting-{n}", "live-test/gap-approval", role_resource(a, VICTIM_ROLE))
            for n in range(WAITING)])
        deadline = time.time() + 240
        while (status := sfn.describe_execution(executionArn=execution)["status"]) == "RUNNING" and time.time() < deadline:
            time.sleep(10)
        print("execution", status)
    finally:
        set_time_limit(hub, RUN["original_time_limit"])


def usage(hub):
    """Lambda usage since setup, per function."""
    cloudwatch = hub.client("cloudwatch")
    window = {"StartTime": datetime.fromisoformat(RUN["started"]), "EndTime": datetime.now(UTC) + timedelta(minutes=1),
              "Period": 60, "Statistics": ["Sum"]}

    def total(metric, function):
        points = cloudwatch.get_metric_statistics(
            Namespace="AWS/Lambda", MetricName=metric,
            Dimensions=[{"Name": "FunctionName", "Value": function}], **window)["Datapoints"]
        return sum(point["Sum"] for point in points)

    functions = [f for page in hub.client("lambda").get_paginator("list_functions").paginate()
                 for f in page["Functions"] if f["FunctionName"].startswith("remediation-orchestrator-")]
    return {"since": RUN["started"], "lambda": {f["FunctionName"]: {
        "memory_mb": f["MemorySize"],
        "invocations": total("Invocations", f["FunctionName"]),
        "duration_ms": round(total("Duration", f["FunctionName"])),
    } for f in functions}}


def event_executions(hub, state_machine):
    """Findings per execution, for the executions that hold the events stage's findings."""
    sfn = hub.client("stepfunctions")
    ids = {f["id"] for name, f in RUN["findings"].items() if name.startswith("event-")}
    counts = []
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=state_machine):
        for execution in page["executions"]:
            if execution["startDate"] < datetime.fromisoformat(RUN["started"]):
                continue
            sent = json.loads(sfn.describe_execution(executionArn=execution["executionArn"])["input"])["detail"]["findings"]
            if any(isinstance(f, dict) and f.get("Id") in ids for f in sent):
                counts.append(len(sent))
    return counts


def collect(hub, a, b):
    accounts = {x.label: x for x in (hub, a, b)}
    out = outputs()
    results = finding_results(hub, accounts, out["ledger_table"])
    for result in results.values():
        for entry in result["ledger"]:
            if entry.get("execution_id"):
                result["automation"]["parameters"] = accounts[result["finding_account"]].client(
                    "ssm").get_automation_execution(
                    AutomationExecutionId=entry["execution_id"])["AutomationExecution"]["Parameters"]

    direct = {name: {
        "execution": timeline(hub, item["execution_arn"]),
        "ledger": {f: ledger_entries(hub, out["ledger_table"], f, wait_seconds=60) for f in item["finding_ids"]},
    } for name, item in RUN["direct"].items()}
    for name, item in direct.items():
        print(name, item["execution"]["status"],
              [(e["outcome"], e.get("guardrail_reason")) for rows in item["ledger"].values() for e in rows])

    per_execution = event_executions(hub, out["state_machine_arn"])
    print("findings per event:", per_execution)
    f34 = hub.client("ssm").get_automation_execution(AutomationExecutionId=RUN["f34"])["AutomationExecution"]
    definition = hub.client("stepfunctions").describe_state_machine(stateMachineArn=out["state_machine_arn"])["definition"]
    evidence = {
        "run_id": RUN["run_id"], "accounts": {x.label: x.id for x in accounts.values()},
        "scoped_approver": RUN["scoped"], "findings": results,
        "events": {"findings_in_one_import_call": EVENT_COUNT, "executions": len(per_execution),
                   "findings_per_execution": per_execution},
        "direct": direct,
        "time_limit": {"before": RUN["original_time_limit"], "after_restore": json.loads(definition)["TimeoutSeconds"]},
        "f34": {"status": f34["AutomationExecutionStatus"], "failure": f34.get("FailureMessage")},
        "block_public_access": {suffix: a.client("s3").get_public_access_block(
            Bucket=a.bucket(suffix))["PublicAccessBlockConfiguration"] for suffix in BUCKETS},
        "role_inline_policies": {role: a.client("iam").list_role_policies(RoleName=role)["PolicyNames"]
                                 for role in (VICTIM_ROLE, TAGGED_ROLE)},
        "usage": usage(hub),
    }
    write_evidence(EVIDENCE, evidence, {**accounts, OUTSIDE.label: OUTSIDE})


def if_exists(call, **kwargs):
    """Call a delete or list; None if the resource is already gone. Any other error is raised."""
    try:
        return call(**kwargs)
    except ClientError as error:
        if error.response["Error"]["Code"] not in (
                "InvalidDocument", "InvalidGroup.NotFound", "NoSuchEntity", "NoSuchBucket", "NotFound", "QueueDoesNotExist",
                "AWS.SimpleQueueService.NonExistentQueue"):
            raise
        return None


def cleanup(hub, a, b):
    # First what weakens the deployment itself.
    if_exists(hub.client("iam").delete_role_policy, RoleName=CALLBACK_ROLE, PolicyName=FAULT_POLICY)
    if "original_time_limit" in RUN:
        set_time_limit(hub, RUN["original_time_limit"])
    table = hub.session.resource("dynamodb").Table(outputs()["policy_table"])
    for item in policies(hub):
        table.delete_item(Key={"match_id": item["match_id"]})
    resolve_findings({x.label: x for x in (hub, a, b)}, "live_test_gaps.py")
    if_exists(hub.client("ssm").delete_document, Name=EXTERNAL_DOCUMENT)
    for account, role in ((hub, APPROVER_ROLE), (hub, NO_GRANT_ROLE), (a, VICTIM_ROLE), (a, TAGGED_ROLE)):
        iam = account.client("iam")
        for policy in (if_exists(iam.list_role_policies, RoleName=role) or {"PolicyNames": []})["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        if_exists(iam.delete_role, RoleName=role)
    for suffix in BUCKETS:
        if_exists(a.client("s3").delete_bucket, Bucket=a.bucket(suffix))
    if "subscription" in RUN:
        if_exists(hub.client("sns").unsubscribe, SubscriptionArn=RUN["subscription"])
    if "queue_url" in RUN:
        if_exists(hub.client("sqs").delete_queue, QueueUrl=RUN["queue_url"])
    RUN.clear()
    RUN["findings"] = {}  # the next setup starts clean
    print("deleted the policies, document, roles, buckets and queue; resolved the findings")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("stage", choices=["setup", "scoped", "findings", "events", "timeout", "collect", "cleanup"])
    parser.add_argument("--hub", required=True, help="profile for the hub account")
    parser.add_argument("--member-a", required=True, help="profile for the first member account")
    parser.add_argument("--member-b", required=True, help="profile for the second member account")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    RUN = json.loads(STATE.read_text()) if STATE.exists() else {"findings": {}}
    live_test.RUN = live_test_playbooks.RUN = RUN  # the shared helpers record into it
    try:
        globals()[args.stage](
            Account("hub", args.hub, args.region),
            Account("member-a", args.member_a, args.region),
            Account("member-b", args.member_b, args.region),
        )
    finally:
        STATE.write_text(json.dumps(RUN, indent=2))
