"""Patch every SSM-managed Windows node in this account and the member accounts now.

Starts the shared PatchWindowsInstance playbook as rate-controlled automations
(MaxConcurrency / MaxErrors), one per account, region and 50 nodes, and writes
one ledger item per execution so the evidence export shows it. Checks the org
circuit breaker and the do-not-remediate=true tag before every start and skips
tagged instances. Run it with --dry-run first. See docs/OPERATIONS.md
"Patch now".
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import boto3
from boto3.dynamodb.conditions import Key

# Same ledger format, breaker check and denylist tag as the Lambda functions.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "terraform" / "lambda" / "common" / "python"))
from remediation_common import guardrails, ledger  # noqa: E402

# A ParameterValues target takes at most 50 values per execution.
CHUNK = 50
KB_IDS = re.compile(r"^KB[0-9]{6,7}(,KB[0-9]{6,7})*$")
ACCOUNT = re.compile(r"^[0-9]{12}$")
TAG = re.compile(r"^[^=]+=.*$")


def _ssm_regions():
    """Every region botocore knows SSM in, across all partitions."""
    session = boto3.Session()
    return {r for p in session.get_available_partitions() for r in session.get_available_regions("ssm", partition_name=p)}


def _csv(value):
    return list(dict.fromkeys(v.strip() for v in value.split(",") if v.strip()))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accounts", default=os.environ.get("PATCH_NOW_ACCOUNTS", ""),
                        help="Comma-separated member account IDs. This account is always included.")
    parser.add_argument("--regions", default="", help="Comma-separated regions. Default: this session's region.")
    parser.add_argument("--kb-ids", default="", help="Comma-separated KB IDs to install. Empty: run the patch baseline.")
    parser.add_argument("--target-tag", default="", help="Key=Value. Only Windows nodes with this tag.")
    parser.add_argument("--max-concurrency", default="10%")
    parser.add_argument("--max-errors", default="10%")
    parser.add_argument("--reboot-option", default="RebootIfNeeded", choices=["RebootIfNeeded", "NoReboot"])
    parser.add_argument("--name-prefix", default=os.environ.get("NAME_PREFIX", "remediation-orchestrator"))
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""),
                        help="Idempotency key: rerunning with the same ID starts nothing twice. Default: GITHUB_RUN_ID, else random.")
    parser.add_argument("--dry-run", action="store_true", help="List the nodes each run would patch; start nothing.")
    args = parser.parse_args(argv)

    args.accounts = _csv(args.accounts)
    args.regions = _csv(args.regions)
    args.kb_ids = args.kb_ids.replace(" ", "")
    bad = [a for a in args.accounts if not ACCOUNT.match(a)] + [r for r in args.regions if r not in _ssm_regions()]
    if bad:
        parser.error(f"not account IDs or regions: {bad}")
    if args.kb_ids and not KB_IDS.match(args.kb_ids):
        parser.error("--kb-ids must look like KB5012345,KB5012346")
    if args.target_tag and not TAG.match(args.target_tag):
        parser.error("--target-tag must be Key=Value")
    return args


def denylisted(ec2):
    """IDs of the instances tagged do-not-remediate=true."""
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag-key", "Values": [guardrails.DENYLIST_TAG_KEY]}])
    return {instance["InstanceId"] for page in pages for reservation in page["Reservations"]
            for instance in reservation["Instances"]
            if any(t["Key"] == guardrails.DENYLIST_TAG_KEY and t.get("Value", "").lower() == "true"
                   for t in instance.get("Tags", []))}


def windows_nodes(ssm, ec2, target_tag):
    """Return (online targets, skipped notes, unmanaged) for Windows nodes.

    unmanaged lists (instance ID, state, Name tag) of Windows EC2 instances
    SSM does not know at all, so nothing here can patch them.
    """
    # PlatformTypes can't be combined with tag filters, so filter locally.
    kwargs, ec2_tag = {}, []
    if target_tag:
        key, value = target_tag.split("=", 1)
        kwargs["Filters"] = [{"Key": f"tag:{key}", "Values": [value]}]
        ec2_tag = [{"Name": f"tag:{key}", "Values": [value]}]
    online, offline, known = [], [], set()
    for page in ssm.get_paginator("describe_instance_information").paginate(**kwargs):
        for node in page["InstanceInformationList"]:
            known.add(node["InstanceId"])
            if node.get("PlatformType") == "Windows":
                (online if node.get("PingStatus") == "Online" else offline).append(node["InstanceId"])

    denied = denylisted(ec2)

    # Separate pass: the denylist check above must not depend on EC2's platform field.
    unmanaged = []
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "platform", "Values": ["windows"]},
        {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}, *ec2_tag])
    for page in pages:
        for reservation in page["Reservations"]:
            for instance in reservation["Instances"]:
                if instance["InstanceId"] not in known:
                    name = next((t.get("Value", "") for t in instance.get("Tags", []) if t["Key"] == "Name"), "")
                    unmanaged.append((instance["InstanceId"], instance["State"]["Name"], name))

    # Hybrid (mi-) nodes have no EC2 tags to check do-not-remediate on.
    hybrid = [i for i in online if not i.startswith("i-")]
    excluded = [i for i in online if i in denied]
    targets = [i for i in online if i.startswith("i-") and i not in denied]
    notes = [(label, ids) for label, ids in (
        ("offline", offline), (f"tagged {guardrails.DENYLIST_TAG_KEY}=true", excluded),
        ("hybrid, do-not-remediate not checkable", hybrid)) if ids]
    return targets, notes, sorted(unmanaged)


def clients(session, sts, partition, own_account, account, region, prefix):
    if account != own_account:
        creds = sts.assume_role(
            RoleArn=f"arn:{partition}:iam::{account}:role/{prefix}-member-patch-now-role",
            RoleSessionName="patch-now",
        )["Credentials"]
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return session.client("ssm", region_name=region), session.client("ec2", region_name=region)


def run(args, session=None):
    session = session or boto3.Session()
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    partition, own_account = identity["Arn"].split(":")[1], identity["Account"]
    hub_region = session.region_name
    prefix = args.name_prefix
    regions = args.regions or [hub_region]
    accounts = [own_account] + [a for a in args.accounts if a != own_account]
    hub_ssm = session.client("ssm", region_name=hub_region)
    breaker_name = f"/{prefix}/paused"

    def paused():
        return not guardrails.check_circuit_breaker(hub_ssm, breaker_name).allowed

    if paused():
        raise SystemExit(f"Circuit breaker {breaker_name} is tripped. Reset it before patching; nothing started.")

    table = session.resource("dynamodb", region_name=hub_region).Table(f"{prefix}-remediation-ledger")
    run_id = f"patch_now:{args.run_id or uuid.uuid4()}"
    print(f"Run {run_id}")
    actor = os.environ.get("GITHUB_ACTOR")
    decided_by = f"{actor} via {identity['Arn']}" if actor else identity["Arn"]
    parameters = {"RebootOption": [args.reboot_option], "FindingId": [run_id]}
    if args.kb_ids:
        parameters["KbIds"] = [args.kb_ids]

    rows, unmanaged, failed, stopped = [], [], False, False
    for account in accounts:
        for region in regions:
            if stopped:
                rows.append((account, region, "-", "NOT STARTED: circuit breaker tripped"))
                continue
            document = f"{prefix}-PatchWindowsInstance"
            if account != own_account:
                # A shared document is started by the owner's ARN.
                document = f"arn:{partition}:ssm:{region}:{own_account}:document/{document}"
            role = f"arn:{partition}:iam::{account}:role/{prefix}-patch-automation-role"
            try:
                ssm, ec2 = clients(session, sts, partition, own_account, account, region, prefix)
                targets, notes, lost = windows_nodes(ssm, ec2, args.target_tag)
                for label, ids in notes:
                    print(f"{account} {region}: skipping {len(ids)} node(s), {label}: {', '.join(ids)}")
                if lost:
                    print(f"{account} {region}: WINDOWS EC2 NOT MANAGED BY SSM (not patched): {len(lost)}")
                    for instance_id, state, name in lost:
                        print(f"  {instance_id:<21}{state:<10}{name}")
                    unmanaged += [(account, region, *i) for i in lost]
                if not targets:
                    rows.append((account, region, 0, "no Windows nodes to patch"))
            except Exception as exc:  # keep patching the other accounts; exit non-zero at the end
                failed = True
                rows.append((account, region, "-", f"ERROR: {exc}"))
                continue
            targets.sort()  # stable chunks, so a retry gets the same client tokens
            for start in range(0, len(targets), CHUNK):
                chunk = targets[start:start + CHUNK]
                if args.dry_run:
                    rows.append((account, region, len(chunk), "dry run: " + ", ".join(chunk)))
                    continue
                if stopped or paused():
                    stopped = failed = True
                    rows.append((account, region, len(chunk), "NOT STARTED: circuit breaker tripped"))
                    continue
                try:
                    # A node tagged since the listing. Block the whole chunk: other
                    # nodes would mean another client token, so a rerun could repeat it.
                    if tagged := denylisted(ec2).intersection(chunk):
                        failed = True
                        rows.append((account, region, len(chunk),
                                     f"NOT STARTED: now tagged {guardrails.DENYLIST_TAG_KEY}: {', '.join(sorted(tagged))}"))
                        continue
                    execution_id = ssm.start_automation_execution(
                        DocumentName=document,
                        Parameters={**parameters, "AutomationAssumeRole": [role]},
                        TargetParameterName="InstanceId",
                        Targets=[{"Key": "ParameterValues", "Values": chunk}],
                        MaxConcurrency=args.max_concurrency,
                        MaxErrors=args.max_errors,
                        # Same run and same nodes: SSM returns the first execution
                        # instead of starting a second one.
                        ClientToken=str(uuid.uuid5(
                            uuid.NAMESPACE_URL, f"{run_id}#{account}#{region}#{','.join(chunk)}")),
                    )["AutomationExecutionId"]
                    rows.append((account, region, len(chunk), execution_id))
                    finding_id = f"{run_id}:{execution_id}"
                    # The ledger's sort key is a timestamp, so a retry that gets the
                    # same execution back would add a second row; skip it instead.
                    if table.query(KeyConditionExpression=Key("finding_id").eq(finding_id), Limit=1)["Items"]:
                        continue
                    table.put_item(Item=ledger.build_ledger_item(
                        finding={
                            "finding_id": finding_id,
                            "account_id": account,
                            "region": region,
                            "resource_arn": "",
                            "resource_type": "AwsEc2Instance",
                            "generator_id": "patch_now",
                            "title": f"Patch now: {len(chunk)} Windows node(s), {args.kb_ids or 'patch baseline'}",
                            "severity_label": "INFORMATIONAL",
                        },
                        policy={
                            "match_id": "patch_now",
                            "mode": "patch_now",
                            "action_document": document,
                            "nist_controls": ["SI-2"],
                        },
                        guardrail_result={"allowed": True, "reason": None},
                        outcome="executed",
                        decided_by=decided_by,
                        execution_id=execution_id,
                        # Started, not finished: patch_now does not wait for it.
                        execution_status="InProgress",
                        timestamp=datetime.now(UTC).isoformat(),
                    ))
                except Exception as exc:  # keep starting the other chunks; exit non-zero at the end
                    failed = True
                    rows.append((account, region, len(chunk), f"ERROR: {exc}"))

    print(f"\nRun {run_id}  KBs: {args.kb_ids or '(patch baseline)'}  reboot: {args.reboot_option}  "
          f"concurrency: {args.max_concurrency}  errors: {args.max_errors}{'  DRY RUN' if args.dry_run else ''}")
    print(f"{'account':<14}{'region':<16}{'nodes':<7}execution")
    for account, region, count, result in rows:
        print(f"{account:<14}{region:<16}{count!s:<7}{result}")
    print(f"Windows EC2 not managed by SSM (not patched): {len(unmanaged)}"
          + (", listed per account and region above" if unmanaged else ""))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(f"### Windows EC2 not managed by SSM (not patched): {len(unmanaged)}\n\n")
            if unmanaged:
                summary.write("| account | region | instance | state | name |\n|---|---|---|---|---|\n")
                # Name tags are free text; keep a | in one from breaking the table.
                summary.writelines("| " + " | ".join(v.replace("|", "\\|") for v in row) + " |\n" for row in unmanaged)
    return rows, failed


def main(argv=None):
    _, failed = run(parse_args(argv))
    if failed:
        raise SystemExit("At least one account or region failed or was not started; see the rows above.")


if __name__ == "__main__":
    main()
