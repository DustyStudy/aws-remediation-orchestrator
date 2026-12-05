"""Blast-radius controls evaluated before any remediation executes.

Three independent checks, any one of which can block an action:

1. **Circuit breaker** - a single SSM parameter that, when "true", pauses
   every remediation org-wide. This is the panic button: an operator (or
   the rate limiter below, automatically) can flip it without touching
   Terraform or redeploying anything.
2. **Rate limit** - a per-policy counter (DynamoDB, hour-bucketed) capping
   how many times a given playbook can fire in an hour. Guards against a
   noisy/misconfigured detector turning into a self-inflicted outage.
3. **Resource denylist** - any resource tagged ``do-not-remediate=true`` is
   skipped, checked generically via the Resource Groups Tagging API so it
   works across resource types without per-service code. The IAM user or
   role a credential playbook would change is checked for the same tag.

After a human approval, ``check_approval`` also confirms the decision
against the item approval_callback reserved in the pending-approvals table.

All three are pure functions of their inputs (clients passed in, not
constructed here) so they're unit-testable without hitting AWS.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

DENYLIST_TAG_KEY = "do-not-remediate"


@dataclass(frozen=True)
class GuardrailResult:
    allowed: bool
    reason: str | None = None
    count: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason}


def check_circuit_breaker(ssm_client: Any, parameter_name: str) -> GuardrailResult:
    try:
        response = ssm_client.get_parameter(Name=parameter_name, WithDecryption=True)
        paused = response["Parameter"]["Value"].strip().lower() == "true"
    except ssm_client.exceptions.ParameterNotFound:
        paused = False
    if paused:
        return GuardrailResult(allowed=False, reason="circuit_breaker_paused")
    return GuardrailResult(allowed=True)


def trip_circuit_breaker(ssm_client: Any, parameter_name: str, kms_key_id: str) -> None:
    """Flip the circuit breaker on. Called by the rate limiter when a
    policy's rate limit is exceeded by a wide enough margin to suggest a
    detector storm rather than ordinary noise (see check_rate_limit)."""
    ssm_client.put_parameter(
        Name=parameter_name,
        Value="true",
        Type="SecureString",
        KeyId=kms_key_id,
        Overwrite=True,
    )


def check_rate_limit(
    dynamodb_client: Any,
    table_name: str,
    policy_id: str,
    max_per_hour: int,
    now: float | None = None,
) -> GuardrailResult:
    """Atomically increment this hour's counter for ``policy_id`` and
    compare against ``max_per_hour``. Uses a conditional update so
    concurrent executions can't both squeak in over the limit.
    """
    now = time.time() if now is None else now
    hour_bucket = int(now // 3600)
    counter_key = f"{policy_id}#{hour_bucket}"
    ttl = int(now) + 7200  # counters self-expire two hours after their bucket

    try:
        response = dynamodb_client.update_item(
            TableName=table_name,
            Key={"counter_key": {"S": counter_key}},
            UpdateExpression="SET #c = if_not_exists(#c, :zero) + :one, #ttl = :ttl",
            ConditionExpression="attribute_not_exists(#c) OR #c < :max",
            ExpressionAttributeNames={"#c": "count", "#ttl": "expires_at"},
            ExpressionAttributeValues={
                ":zero": {"N": "0"},
                ":one": {"N": "1"},
                ":max": {"N": str(max_per_hour)},
                ":ttl": {"N": str(ttl)},
            },
            ReturnValues="UPDATED_NEW",
        )
    except dynamodb_client.exceptions.ConditionalCheckFailedException:
        return GuardrailResult(allowed=False, reason="rate_limit_exceeded")

    count = int(response["Attributes"]["count"]["N"])
    return GuardrailResult(allowed=True, reason=f"count={count}/{max_per_hour}", count=count)


def check_resource_denylist(tagging_client: Any, resource_arn: str) -> GuardrailResult:
    # Third-party findings (Wiz, for one) can name a resource by an id that
    # isn't an ARN, and the tagging API rejects those outright.
    if not resource_arn.startswith("arn:"):
        return GuardrailResult(allowed=True)
    response = tagging_client.get_resources(ResourceARNList=[resource_arn])
    for mapping in response.get("ResourceTagMappingList", []):
        for tag in mapping.get("Tags", []):
            if tag.get("Key") == DENYLIST_TAG_KEY and tag.get("Value", "").lower() == "true":
                return GuardrailResult(allowed=False, reason="resource_tagged_do_not_remediate")
    return GuardrailResult(allowed=True)


def check_principal_denylist(iam_client: Any, user_name: str, role_name: str) -> GuardrailResult:
    """The credential playbooks change an IAM user or role that the
    finding's resource ARN does not name (an access key id, or the
    instance the role's credentials left). Check that principal's own tag.
    A principal that no longer exists (or a GuardDuty sample finding's
    made-up name) has no tag to honor. Other errors propagate, so the
    workflow fails closed."""

    def read(call: Any, **kwargs: str) -> list[dict[str, str]]:
        tags: list[dict[str, str]] = []
        try:
            while True:
                page = call(**kwargs)
                tags += page.get("Tags", [])
                if not page.get("IsTruncated"):
                    return tags
                kwargs["Marker"] = page["Marker"]
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchEntity":
                return []
            raise

    tags = []
    if user_name:
        tags += read(iam_client.list_user_tags, UserName=user_name)
    if role_name:
        tags += read(iam_client.list_role_tags, RoleName=role_name)
    for tag in tags:
        if tag.get("Key") == DENYLIST_TAG_KEY and tag.get("Value", "").lower() == "true":
            return GuardrailResult(allowed=False, reason="principal_tagged_do_not_remediate")
    return GuardrailResult(allowed=True)


def iam_principal_from_arn(resource_arn: str) -> tuple[str, str]:
    """(user_name, role_name) when ``resource_arn`` names an IAM user or
    role, as Security Hub IAM.3/IAM.22 findings do; ("", "") otherwise.
    The tagging API returns no tags for IAM users or roles, so these are
    read with check_principal_denylist. The name is the last path segment.
    """
    parts = resource_arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn" or parts[2] != "iam" or parts[3]:
        return "", ""
    kind, _, path = parts[5].partition("/")
    name = path.rsplit("/", 1)[-1]
    if not name:
        return "", ""
    if kind == "user":
        return name, ""
    if kind == "role":
        return "", name
    return "", ""


def check_approval(
    dynamodb_client: Any,
    table_name: str,
    approval: Any,
    finding_id: str,
    policy_id: str,
    workflow_execution_arn: str,
) -> GuardrailResult:
    """Confirm an approval the state machine received matches the decision
    approval_callback reserved in the pending-approvals table.

    The task output alone is not proof: anyone holding the task token and
    states:SendTaskSuccess could send ``{"decision": "approve"}`` and name
    any approver. The reserved item can only be written by the callback,
    after IAM authentication and signature checks.
    """
    blocked = GuardrailResult(allowed=False, reason="approval_not_verified")
    if not isinstance(approval, dict):
        return blocked
    approval_id = approval.get("approval_id")
    decided_by = approval.get("decided_by")
    if not (isinstance(approval_id, str) and approval_id and isinstance(decided_by, str) and decided_by):
        return blocked

    item = dynamodb_client.get_item(
        TableName=table_name, Key={"approval_id": {"S": approval_id}}, ConsistentRead=True
    ).get("Item")
    if not item:
        return blocked

    def value(name: str) -> str | None:
        return (item.get(name) or {}).get("S")

    if (
        approval.get("decision") != "approve"
        or value("decision") != "approve"
        or value("decided_by") != decided_by
        or value("finding_id") != finding_id
        or value("policy_id") != policy_id
    ):
        return blocked
    # The approval must be this execution's own, not another execution's
    # approval of the same finding replayed with a leaked task token.
    if not workflow_execution_arn or value("workflow_execution_arn") != workflow_execution_arn:
        return blocked
    return GuardrailResult(allowed=True)
