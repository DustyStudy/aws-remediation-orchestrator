"""Patch every SSM-managed Windows node in this account and the member accounts now.

Starts the shared PatchWindowsInstance playbook as rate-controlled automations
(MaxConcurrency / MaxErrors), one per account, region and 50 nodes, and writes
one ledger item per execution so the evidence export shows it. Refuses while
the org circuit breaker is tripped. Run it with --dry-run first. See
docs/OPERATIONS.md "Patch now".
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

# Same ledger format and breaker check as the Lambda functions.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "terraform" / "lambda" / "common" / "python"))
from remediation_common import guardrails, ledger  # noqa: E402

# A ParameterValues target takes at most 50 values per execution.
CHUNK = 50
KB_IDS = re.compile(r"^KB[0-9]{6,7}(,KB[0-9]{6,7})*$")
ACCOUNT = re.compile(r"^[0-9]{12}$")
TAG = re.compile(r"^[^=]+=.*$")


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
    parser.add_argument("--dry-run", action="store_true", help="List the nodes each run would patch; start nothing.")
    args = parser.parse_args(argv)

    args.accounts = [a.strip() for a in args.accounts.split(",") if a.strip()]
    args.regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    args.kb_ids = args.kb_ids.replace(" ", "")
    bad = [a for a in args.accounts if not ACCOUNT.match(a)]
    if bad:
        parser.error(f"not 12-digit account IDs: {bad}")
    if args.kb_ids and not KB_IDS.match(args.kb_ids):
        parser.error("--kb-ids must look like KB5012345,KB5012346")
    if args.target_tag and not TAG.match(args.target_tag):
        parser.error("--target-tag must be Key=Value")
    return args


def windows_nodes(ssm, target_tag):
    """Online and offline SSM-managed Windows node IDs, optionally by tag."""
    filters = [{"Key": "PlatformTypes", "Values": ["Windows"]}]
    if target_tag:
        key, value = target_tag.split("=", 1)
        filters.append({"Key": f"tag:{key}", "Values": [value]})
    online, offline = [], []
    for page in ssm.get_paginator("describe_instance_information").paginate(Filters=filters):
        for node in page["InstanceInformationList"]:
            (online if node.get("PingStatus") == "Online" else offline).append(node["InstanceId"])
    return online, offline


def ssm_client(session, sts, partition, own_account, account, region, prefix):
    if account == own_account:
        return session.client("ssm", region_name=region)
    creds = sts.assume_role(
        RoleArn=f"arn:{partition}:iam::{account}:role/{prefix}-member-execution-role",
        RoleSessionName="patch-now",
    )["Credentials"]
    return boto3.client(
        "ssm",
        region_name=region,
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def run(args, session=None):
    session = session or boto3.Session()
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    partition, own_account = identity["Arn"].split(":")[1], identity["Account"]
    hub_region = session.region_name
    prefix = args.name_prefix
    regions = args.regions or [hub_region]
    accounts = [own_account] + [a for a in args.accounts if a != own_account]

    breaker = guardrails.check_circuit_breaker(session.client("ssm", region_name=hub_region), f"/{prefix}/paused")
    if not breaker.allowed:
        raise SystemExit(f"Circuit breaker /{prefix}/paused is tripped. Reset it before patching; nothing started.")

    table = session.resource("dynamodb", region_name=hub_region).Table(f"{prefix}-remediation-ledger")
    run_id = f"patch_now:{uuid.uuid4()}"
    actor = os.environ.get("GITHUB_ACTOR")
    decided_by = f"{actor} via {identity['Arn']}" if actor else identity["Arn"]
    parameters = {"RebootOption": [args.reboot_option], "FindingId": [run_id]}
    if args.kb_ids:
        parameters["KbIds"] = [args.kb_ids]

    rows, failed = [], False
    for account in accounts:
        for region in regions:
            document = f"{prefix}-PatchWindowsInstance"
            if account != own_account:
                # A shared document is started by the owner's ARN.
                document = f"arn:{partition}:ssm:{region}:{own_account}:document/{document}"
            role = f"arn:{partition}:iam::{account}:role/{prefix}-patch-automation-role"
            try:
                ssm = ssm_client(session, sts, partition, own_account, account, region, prefix)
                online, offline = windows_nodes(ssm, args.target_tag)
                if offline:
                    print(f"{account} {region}: skipping {len(offline)} offline Windows node(s): {', '.join(offline)}")
                if not online:
                    rows.append((account, region, 0, "no online Windows nodes"))
                for start in range(0, len(online), CHUNK):
                    chunk = online[start:start + CHUNK]
                    if args.dry_run:
                        rows.append((account, region, len(chunk), "dry run: " + ", ".join(chunk)))
                        continue
                    execution_id = ssm.start_automation_execution(
                        DocumentName=document,
                        Parameters={**parameters, "AutomationAssumeRole": [role]},
                        TargetParameterName="InstanceId",
                        Targets=[{"Key": "ParameterValues", "Values": chunk}],
                        MaxConcurrency=args.max_concurrency,
                        MaxErrors=args.max_errors,
                    )["AutomationExecutionId"]
                    rows.append((account, region, len(chunk), execution_id))
                    table.put_item(Item=ledger.build_ledger_item(
                        finding={
                            "finding_id": f"{run_id}:{execution_id}",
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
            except Exception as exc:  # keep patching the other accounts; exit non-zero at the end
                failed = True
                rows.append((account, region, "-", f"ERROR: {exc}"))

    print(f"\nRun {run_id}  KBs: {args.kb_ids or '(patch baseline)'}  reboot: {args.reboot_option}  "
          f"concurrency: {args.max_concurrency}  errors: {args.max_errors}{'  DRY RUN' if args.dry_run else ''}")
    print(f"{'account':<14}{'region':<16}{'nodes':<7}execution")
    for account, region, count, result in rows:
        print(f"{account:<14}{region:<16}{count!s:<7}{result}")
    return rows, failed


def main(argv=None):
    _, failed = run(parse_args(argv))
    if failed:
        raise SystemExit("At least one account or region failed; see ERROR rows above.")


if __name__ == "__main__":
    main()
