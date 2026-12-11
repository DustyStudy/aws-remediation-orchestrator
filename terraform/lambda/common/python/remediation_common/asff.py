"""Normalize an AWS Security Finding Format (ASFF) record.

Security Hub is the ingestion point: GuardDuty, Config, Inspector, Macie,
IAM Access Analyzer, and third-party findings (Wiz, etc.) all land here as
ASFF, so normalizing against ASFF - rather than each source's native shape -
lets one state machine handle any of them.
"""
from __future__ import annotations

import re
from typing import Any

_INSTANCE_ARN = re.compile(r"arn:([a-z-]+):ec2:([a-z0-9-]+):([0-9]{12}):instance/i-(?:[0-9a-f]{8}|[0-9a-f]{17})")

class MalformedFindingError(ValueError):
    """Raised when a Security Hub finding is missing fields we require."""


def normalize(finding: dict[str, Any], hub_account_id: str | None = None) -> dict[str, Any]:
    """Reduce a raw ASFF finding to the fields the state machine needs.

    Deliberately narrow: this is not a general-purpose ASFF parser, it's the
    subset of fields the policy registry, guardrails, and ledger actually
    key on. Extend it as new policies need more signal.

    ``hub_account_id`` is the orchestrator's own account; without it no Wiz
    bridge finding is rerouted to its instance's account.
    """
    if not isinstance(finding, dict):
        raise MalformedFindingError("finding must be an object")
    for field in ("Id", "ProductArn", "Title", "GeneratorId", "AwsAccountId"):
        if not isinstance(finding.get(field), str) or not finding[field].strip():
            raise MalformedFindingError(f"finding requires a nonempty string: {field}")
    for field, item_type in (("Types", str), ("Resources", dict), ("Vulnerabilities", dict)):
        values = finding.get(field) or []
        if not isinstance(values, list) or not all(isinstance(item, item_type) for item in values):
            raise MalformedFindingError(f"invalid {field} list")
    provider = finding.get("FindingProviderFields")
    if provider is not None and not isinstance(provider, dict):
        raise MalformedFindingError("invalid FindingProviderFields")
    provider = provider or {}
    provider_types = provider.get("Types")
    if provider_types is not None and (
        not isinstance(provider_types, list) or not all(isinstance(item, str) for item in provider_types)
    ):
        raise MalformedFindingError("invalid FindingProviderFields.Types list")
    try:
        finding_id = finding["Id"]
        product_arn = finding["ProductArn"]
        title = finding["Title"]
        # BatchUpdateFindings lets any account with that permission rewrite
        # top-level Types and Severity on a genuine AWS finding without
        # changing ProductArn, so the policy's product binding alone can't
        # stop a retyped finding. FindingProviderFields only the product
        # itself can set (BatchImportFindings); top-level is the fallback
        # for findings that don't carry it.
        types = provider_types if provider_types is not None else (finding.get("Types") or [])
        generator_id = finding["GeneratorId"]
        severity_label = (provider.get("Severity") or {}).get("Label") or (
            finding.get("Severity") or {}
        ).get("Label", "INFORMATIONAL")
        workflow_status = finding.get("Workflow", {}).get("Status", "NEW")
        record_state = finding.get("RecordState", "ACTIVE")
        aws_account_id = finding["AwsAccountId"]
        region = finding.get("Region") or _region_from_arn(product_arn)
        resources = finding.get("Resources") or []
    except KeyError as exc:
        raise MalformedFindingError(f"finding missing required field: {exc}") from exc

    primary_resource = resources[0] if resources else {"Id": ""}
    # ASFF requires a string Id on every resource.
    if not isinstance(primary_resource.get("Id"), str):
        raise MalformedFindingError("invalid Resources[0].Id")
    routed_account_id = (
        _wiz_bridge_instance_account(finding, primary_resource, region, hub_account_id) or aws_account_id
    )

    normalized = {
        "finding_id": finding_id,
        "product_arn": product_arn,
        "product": _product(product_arn),
        "title": title,
        "types": types,
        "type_prefix": types[0] if types else "",
        "generator_id": generator_id,
        "severity_label": severity_label,
        "workflow_status": workflow_status,
        "record_state": record_state,
        "account_id": routed_account_id,
        "region": region,
        "resource_arn": _canonical_resource_arn(primary_resource.get("Id", "")),
        "resource_type": primary_resource.get("Type", "Other"),
        "resource_tags": primary_resource.get("Tags") or {},
        "principal_role_name": _assumed_role_name(resources),
        "principal_user_name": _iam_user_name(resources),
        "vulnerability_id": _vulnerability_id(finding.get("Vulnerabilities") or []),
        "first_observed_at": finding.get("FirstObservedAt", finding.get("CreatedAt", "")),
        "description": finding.get("Description", ""),
    }
    if routed_account_id != aws_account_id:
        # lookup_policy never lets a rerouted finding run unattended.
        normalized["rerouted_from_account_id"] = aws_account_id
    return normalized


def should_process(normalized: dict[str, Any]) -> bool:
    """Filter out findings the state machine shouldn't act on at all.

    Archived/suppressed findings and ones already worked (workflow status
    other than NEW) are noise here - Security Hub, not this system, is the
    source of truth for triage state.
    """
    return normalized["record_state"] == "ACTIVE" and normalized["workflow_status"] in (
        "NEW",
        "NOTIFIED",
    )


SEVERITY_ORDER = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def meets_severity_threshold(severity_label: str, threshold: str | None) -> bool:
    """True if ``severity_label`` is at or above ``threshold`` (None = no floor)."""
    if not threshold:
        return True
    try:
        return SEVERITY_ORDER.index(severity_label) >= SEVERITY_ORDER.index(threshold)
    except ValueError:
        # Unknown label - fail open to "meets threshold" so an unrecognized
        # severity doesn't silently get skipped; the ledger entry still
        # records the raw label for a human to notice.
        return True


def _access_key_details(resources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """AwsIamAccessKey details from every resource, in order.

    GuardDuty IAM findings put the caller in an AwsIamAccessKey resource,
    but it isn't always first: InstanceCredentialExfiltration lists the
    EC2 instance before the key.
    """
    return [
        (resource.get("Details") or {}).get("AwsIamAccessKey") or {}
        for resource in resources
        if resource.get("Type") == "AwsIamAccessKey"
    ]


def _iam_user_name(resources: list[dict[str, Any]]) -> str:
    """Name of the IAM user whose access key a finding names, or ""."""
    for details in _access_key_details(resources):
        if details.get("PrincipalType") == "IAMUser" and details.get("PrincipalName"):
            return details["PrincipalName"]
    return ""


def _assumed_role_name(resources: list[dict[str, Any]]) -> str:
    """Name of the IAM role behind a role-session access key, or "".

    For stolen role credentials PrincipalType is AssumedRole and
    PrincipalName is the role. SessionContext.SessionIssuer names the role
    directly when present, so it wins.
    """
    for details in _access_key_details(resources):
        issuer = (details.get("SessionContext") or {}).get("SessionIssuer") or {}
        if issuer.get("Type") == "Role" and issuer.get("UserName"):
            return issuer["UserName"]
        if details.get("PrincipalType") == "AssumedRole" and details.get("PrincipalName"):
            return details["PrincipalName"]
    return ""


def _canonical_resource_arn(arn: str) -> str:
    """Amazon Inspector names an instance ``arn:...:ec2:<region>:<account>:i-...``,
    without the ``instance/`` the tagging API and the do-not-remediate
    denylist need. Every other id is returned unchanged.
    """
    parts = arn.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn" and parts[2] == "ec2" and parts[5].startswith("i-"):
        parts[5] = f"instance/{parts[5]}"
        return ":".join(parts)
    return arn


def _wiz_bridge_instance_account(
    finding: dict[str, Any], resource: dict[str, Any], region: str, hub_account_id: str | None
) -> str:
    """Account of the EC2 instance named by a wiz-finding-bridge finding, or "".

    The bridge imports through the hub's default product, which only accepts
    AwsAccountId equal to the caller, so a Wiz finding about a member
    instance arrives with the hub's AwsAccountId. Only that exact shape
    (hub's AwsAccountId and default product, "wiz/" generator, a strict
    instance ARN in the finding's partition and region) is routed to the
    instance's account. Requiring the hub keeps a member's self-imported
    finding from targeting another member; check_guardrails still blocks
    accounts that aren't onboarded.
    """
    account = finding["AwsAccountId"]
    if not hub_account_id or account != hub_account_id:
        return ""
    partition = finding["ProductArn"].split(":")[1] if finding["ProductArn"].count(":") >= 5 else ""
    own_default = f"arn:{partition}:securityhub:{region}:{account}:product/{account}/default"
    if finding["ProductArn"] != own_default or not finding["GeneratorId"].startswith("wiz/"):
        return ""
    if resource.get("Type") != "AwsEc2Instance":
        return ""
    match = _INSTANCE_ARN.fullmatch(resource["Id"])
    if not match or match.group(1) != partition or match.group(2) != region:
        return ""
    return match.group(3)


def _vulnerability_id(vulnerabilities: list[dict[str, Any]]) -> str:
    """CVE (or other advisory) id of a vulnerability finding, or "".

    Amazon Inspector sends one finding per vulnerability per resource, so
    the first entry is the finding's vulnerability.
    """
    for vulnerability in vulnerabilities:
        if isinstance(vulnerability.get("Id"), str):
            return vulnerability["Id"]
    return ""


def _product(product_arn: str) -> str:
    """``<company>/<product>`` from a ProductArn, such as ``aws/guardduty``.

    Security Hub sets this from the integration that imported the finding:
    a caller of BatchImportFindings gets ``<account>/default`` and cannot
    claim ``aws/guardduty``. Region and partition are dropped so one policy
    works in every region.
    """
    _, sep, product = product_arn.partition(":product/")
    return product if sep else ""


def _region_from_arn(arn: str) -> str:
    parts = arn.split(":")
    return parts[3] if len(parts) > 3 else ""
