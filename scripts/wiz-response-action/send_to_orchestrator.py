"""Wiz custom response action: hand one resource to the remediation orchestrator.

Run by Wiz Outpost Lite with a role in the account that owns the resource. It imports one
ASFF finding into that account's Security Hub, in the orchestrator's region,
and stops. The orchestrator then does the policy match, guardrails, approval,
playbook and ledger as for any other finding. Success in Wiz means "handed
off", not "fixed", so there is no revert function.

Set ORCHESTRATOR_REGION below before you upload this file. Needs one
permission in the target account: securityhub:BatchImportFindings. See
README.md next to this file.
"""
import re
import uuid
from datetime import datetime, timezone

from wiz.context import AwsRemediationContext
from wiz.logger import logger
from wiz.models import TargetRemediationArgs
from wiz.safe_remediate import remediate_and_log_error

# Edit before upload: there is no confirmed way to pass settings to an action.
ORCHESTRATOR_REGION = ""  # the region the orchestrator is deployed in, e.g. "us-east-1"
# GeneratorId is "wiz/action/<ACTION_NAME>". Upload a second copy with another
# name when one resource type needs two playbooks (isolate or patch an instance).
ACTION_NAME = "handoff"

# The resource types the orchestrator's playbooks can act on from the ARN alone.
# ASCII-only classes and fullmatch: the value ends up in a finding that can
# start a playbook, so nothing loosely ARN-shaped gets through.
_PARTITION = r"arn:(?P<partition>[a-z-]+)"
_EC2 = _PARTITION + r":ec2:(?P<region>[a-z0-9-]+):(?P<account>[0-9]{12})"
_ID = r"(?:[0-9a-f]{8}|[0-9a-f]{17})"
_RESOURCES = (
    # No "/key": an object ARN is not a bucket.
    ("AwsS3Bucket", re.compile(_PARTITION + r":s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")),
    ("AwsEc2SecurityGroup", re.compile(_EC2 + r":security-group/sg-" + _ID)),
    ("AwsEc2Instance", re.compile(_EC2 + r":instance/i-" + _ID)),
    ("AwsIamUser", re.compile(_PARTITION + r":iam::(?P<account>[0-9]{12}):user/(?:[!-~]+/)?[A-Za-z0-9+=,.@_-]{1,64}")),
)


def _parse(arn):
    """(ASFF resource type, named ARN parts) for a supported ARN."""
    if isinstance(arn, str):
        for resource_type, pattern in _RESOURCES:
            match = pattern.fullmatch(arn)
            if match:
                return resource_type, match.groupdict()
    raise ValueError(
        f"Unsupported resource {arn!r}: expected the ARN of an S3 bucket, "
        "EC2 security group, EC2 instance or IAM user."
    )


def remediate(context: AwsRemediationContext):
    if not ORCHESTRATOR_REGION:
        raise ValueError("ORCHESTRATOR_REGION is not set. Edit it at the top of this file and upload it again.")
    args: TargetRemediationArgs = context.get_remediation_args()
    arn = args.providerUniqueId
    resource_type, parts = _parse(arn)

    session = context.get_session()
    partition = session.get_partition_for_region(ORCHESTRATOR_REGION)
    if parts["partition"] != partition:
        raise ValueError(f"{arn} is in partition {parts['partition']}, the orchestrator is in {partition}.")
    # The session is already the target account's remediation role.
    account = session.client("sts", region_name=ORCHESTRATOR_REGION).get_caller_identity()["Account"]
    # S3 ARNs carry no account; the S3 playbook passes this one as ExpectedBucketOwner.
    if parts.get("account", account) != account:
        raise ValueError(f"{arn} is not in account {account}, the account this action runs in.")
    # The orchestrator reads the do-not-remediate tag and runs playbooks in its
    # own region only. A resource elsewhere imported here would skip that tag
    # check, so refuse it. IAM is global.
    if resource_type != "AwsIamUser":
        region = parts.get("region") or args.region
        if region != ORCHESTRATOR_REGION:
            raise ValueError(
                f"{arn} is in region {region or '(not given)'}, the orchestrator serves only {ORCHESTRATOR_REGION}."
            )

    # Unique per run: BatchImportFindings cannot reset Workflow, so a stable id
    # that someone RESOLVED earlier would be skipped while Wiz shows success.
    finding_id = f"wiz/action/{ACTION_NAME}/{uuid.uuid4()}"
    # timezone.utc, not datetime.UTC (3.11+): the Outpost runner's Python version is unconfirmed.
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"  # noqa: UP017
    title = f"Wiz response action {ACTION_NAME}: {arn}"
    finding = {
        "SchemaVersion": "2018-10-08",
        "Id": finding_id,
        "ProductArn": f"arn:{partition}:securityhub:{ORCHESTRATOR_REGION}:{account}:product/{account}/default",
        "GeneratorId": f"wiz/action/{ACTION_NAME}",
        "AwsAccountId": account,
        "Types": ["Software and Configuration Checks/Wiz"],
        "CreatedAt": now,
        "UpdatedAt": now,
        # Fixed: Wiz passes no severity in any documented field, and someone
        # chose to hand this resource off.
        "Severity": {"Label": "HIGH"},
        "Title": title[:256],
        "Description": f"Handed to the remediation orchestrator by a Wiz response action: {arn}"[:1024],
        "Resources": [{"Type": resource_type, "Id": arn, "Region": ORCHESTRATOR_REGION, "Partition": partition}],
    }
    # A ClientError propagates, so Wiz shows the run as failed.
    response = session.client("securityhub", region_name=ORCHESTRATOR_REGION).batch_import_findings(Findings=[finding])
    if response.get("FailedCount"):
        raise RuntimeError(f"Security Hub rejected the finding: {response.get('FailedFindings')}")
    logger.info("Handed off to the remediation orchestrator", finding_id=finding_id, resource=arn, account=account)


if __name__ == "__main__":
    remediate_and_log_error(remediate)
