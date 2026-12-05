"""State machine step 3: blast-radius guardrails.

Runs all three checks from remediation_common.guardrails even if an
earlier one already fails, so the ledger entry (written later, from
``guardrail_result``) always shows the full picture rather than just
whichever check happened to run first - useful when debugging why a
finding wasn't acted on.

Only findings whose policy can act (``auto`` or ``approval_required``)
count toward the rate limit. If it is blown by more than
``CIRCUIT_BREAKER_MULTIPLIER``x its threshold, trips the org-wide circuit
breaker: that's the signal a detector is storming rather than a policy just
needing a higher limit.

The do-not-remediate tag is read on the resource and, for credential
findings, on the IAM user or role a playbook would change. In org mode
(see docs/ORG_MODE.md) both are read in the account that owns them. A
finding from an account the orchestrator has no roles in (outside org
mode: any other account) is blocked as account_not_onboarded, and one from
another region as region_not_served.

With ``recheck`` set, the state machine is asking again after a human
approved: an approval can wait up to the approval timeout, and a circuit
breaker or do-not-remediate tag set meanwhile must still stop the action.
The rate limit was already counted for this finding, so a recheck neither
counts it again nor trips the breaker. A recheck also confirms the approval
against the item approval_callback reserved in the pending-approvals table,
so a forged SendTaskSuccess with a leaked task token cannot approve.
"""
from __future__ import annotations

import os
from typing import Any

import boto3
from remediation_common import crossaccount, guardrails

_ssm = boto3.client("ssm")
_dynamodb = boto3.client("dynamodb")
_tagging = boto3.client("resourcegroupstaggingapi")
_iam = boto3.client("iam")
_sts = boto3.client("sts")

PAUSE_PARAMETER_NAME = os.environ["PAUSE_PARAMETER_NAME"]
PAUSE_PARAMETER_KMS_KEY_ID = os.environ["PAUSE_PARAMETER_KMS_KEY_ID"]
RATE_LIMIT_TABLE_NAME = os.environ["RATE_LIMIT_TABLE_NAME"]
PENDING_APPROVALS_TABLE_NAME = os.environ["PENDING_APPROVALS_TABLE_NAME"]
CIRCUIT_BREAKER_MULTIPLIER = float(os.environ.get("CIRCUIT_BREAKER_MULTIPLIER", "3"))
MEMBER_GUARDRAILS_ROLE_NAME = os.environ.get("MEMBER_GUARDRAILS_ROLE_NAME", "")
MEMBER_ACCOUNT_IDS = [a for a in os.environ.get("MEMBER_ACCOUNT_IDS", "").split(",") if a]
# Only these modes ever run a playbook, so only they count toward the rate limit.
ACTING_MODES = ("auto", "approval_required")


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    finding = event["finding"]
    matched_policy = event["policy"]
    account_id = finding.get("account_id", "")
    function_arn = context.invoked_function_arn

    # Checked first, and without touching the rate limit: the orchestrator
    # has no role to act with in this account, so nothing below applies.
    if not crossaccount.is_onboarded(function_arn, account_id, MEMBER_ACCOUNT_IDS):
        return _blocked(finding, matched_policy, "account_not_onboarded")
    # The tag lookups and the playbooks run in this function's region (and
    # S3/IAM playbooks act globally), so a finding aggregated from another
    # region would be checked and acted on against the wrong scope.
    if finding.get("region") != function_arn.split(":")[3]:
        return _blocked(finding, matched_policy, "region_not_served")

    breaker = guardrails.check_circuit_breaker(_ssm, PAUSE_PARAMETER_NAME)

    if event.get("recheck") is True:
        rate = guardrails.GuardrailResult(allowed=True, reason="counted_before_approval")
    elif matched_policy.get("mode") not in ACTING_MODES:
        # dry_run/ignore (including severity-floored findings) never act, so
        # they must not spend an acting policy's budget or trip the breaker.
        rate = guardrails.GuardrailResult(allowed=True, reason="not_counted_non_acting_mode")
    else:
        max_per_hour = int(matched_policy.get("max_actions_per_hour", 10))
        rate = guardrails.check_rate_limit(
            _dynamodb, RATE_LIMIT_TABLE_NAME, matched_policy["match_id"], max_per_hour
        )
        if not rate.allowed and rate.reason == "rate_limit_exceeded":
            _maybe_trip_breaker(matched_policy["match_id"], max_per_hour)

    member = crossaccount.member_client_kwargs(
        _sts, function_arn, account_id, MEMBER_GUARDRAILS_ROLE_NAME
    )
    tagging = boto3.client("resourcegroupstaggingapi", **member) if member else _tagging
    resource_arn = finding["resource_arn"]
    # Wiz imports resources as type "Other", so a policy routed to the S3
    # playbook also marks a bare name as a bucket.
    s3_playbook = str(matched_policy.get("action_document", "")).endswith("S3PublicAccessRemediation")
    if resource_arn and not resource_arn.startswith("arn:") and (
        finding.get("resource_type") == "AwsS3Bucket" or s3_playbook
    ):
        # A bucket can be named by its bare name; its ARN has no region or account.
        resource_arn = f"arn:{function_arn.split(':')[1]}:s3:::{resource_arn}"
    resource = guardrails.check_resource_denylist(tagging, resource_arn)
    # The principal a credential playbook changes, and an IAM user or role
    # that is itself the finding's resource.
    principals = [
        (finding.get("principal_user_name") or "", finding.get("principal_role_name") or ""),
        guardrails.iam_principal_from_arn(resource_arn),
    ]
    principal = guardrails.GuardrailResult(allowed=True)
    for user_name, role_name in dict.fromkeys(principals):
        if principal.allowed and (user_name or role_name):
            iam = boto3.client("iam", **member) if member else _iam
            principal = guardrails.check_principal_denylist(iam, user_name, role_name)
    denylist = resource if not resource.allowed else principal

    checks = [breaker, rate, denylist]
    result: dict[str, Any] = {
        "circuit_breaker": breaker.to_dict(),
        "rate_limit": rate.to_dict(),
        "denylist": denylist.to_dict(),
    }
    if event.get("recheck") is True:
        approval = guardrails.check_approval(
            _dynamodb,
            PENDING_APPROVALS_TABLE_NAME,
            event.get("approval"),
            finding.get("finding_id", ""),
            matched_policy.get("match_id", ""),
            event.get("workflow_execution_arn", ""),
        )
        checks.append(approval)
        result["approval"] = approval.to_dict()

    reasons = [r.reason for r in checks if not r.allowed and r.reason]
    return {
        "finding": finding,
        "policy": matched_policy,
        "guardrail_result": {
            "allowed": all(r.allowed for r in checks),
            "reason": "; ".join(reasons) if reasons else None,
            **result,
        },
    }


def _blocked(finding: dict[str, Any], matched_policy: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "finding": finding,
        "policy": matched_policy,
        "guardrail_result": {"allowed": False, "reason": reason},
    }


def _maybe_trip_breaker(policy_id: str, max_per_hour: int) -> None:
    """Best-effort: count this blocked attempt and trip the breaker once
    the hour's total reaches ``CIRCUIT_BREAKER_MULTIPLIER`` times the limit.

    ``check_rate_limit`` stops incrementing at ``max_per_hour``, so the call
    below repeats it with a ceiling high enough to keep counting. That
    increment is what lets the total climb past the limit at all.
    Never blocks the guardrail decision above if this fails.
    """
    try:
        over_by = guardrails.check_rate_limit(
            _dynamodb, RATE_LIMIT_TABLE_NAME, policy_id, max_per_hour * 1000
        )
        if (over_by.count or 0) >= max_per_hour * CIRCUIT_BREAKER_MULTIPLIER:
            guardrails.trip_circuit_breaker(_ssm, PAUSE_PARAMETER_NAME, PAUSE_PARAMETER_KMS_KEY_ID)
    except Exception as exc:  # noqa: BLE001 - guardrail tripping must never block the guardrail decision itself
        print(f"WARN: circuit-breaker check for policy {policy_id!r} failed, leaving breaker as-is: {exc}")
