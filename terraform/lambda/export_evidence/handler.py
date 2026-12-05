"""Scheduled step (not part of the state machine): turn ledger entries into
grc-evidence-automation-shaped evidence documents.

Runs on an EventBridge schedule (default: daily, see variables.tf
``evidence_export_schedule``). Ledger time is cut into fixed, closed UTC
periods of ``LOOKBACK_HOURS`` (default 24: whole UTC days), aligned to the
Unix epoch, and each run exports the last ``EXPORT_PERIODS`` periods that
have fully ended. It writes one JSON document per (account, region) pair
with activity in a period to S3, keyed by the period's start, at
``s3://<bucket>/remediation-orchestrator/periods/<YYYY-MM-DD>/<account>-<region>.json``
(``<YYYY-MM-DDTHHZ>`` for periods shorter than a day). Because the periods
don't move with the run time, schedule jitter can't skip or split one, a
sub-daily schedule rewrites the same documents instead of overlapping
ones, and a ledger row written late (a retried step) is picked up when the
next run re-exports its period. The documents are deterministic, so a
rewrite of an unchanged period changes nothing.

Uses a table scan with a FilterExpression on execution_ts rather than a
GSI-backed query. That's fine at the volume a single organization's
Security Hub findings actually produce (low thousands/day at the high
end); if the ledger grows large enough for that to matter, add a GSI
keyed on a date-bucket attribute and query per bucket instead - noted as
the first place to optimize in docs/ARCHITECTURE.md.
"""
from __future__ import annotations

import json
import os
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from remediation_common import ledger

_dynamodb = boto3.resource("dynamodb")
_s3 = boto3.client("s3")

LEDGER_TABLE_NAME = os.environ["LEDGER_TABLE_NAME"]
EVIDENCE_BUCKET_NAME = os.environ["EVIDENCE_BUCKET_NAME"]
LOOKBACK_HOURS = int(os.environ.get("LOOKBACK_HOURS", "24"))
# Each run re-exports this many ended periods, so a row written up to one
# period late, or a run skipped by the scheduler, is still exported.
EXPORT_PERIODS = 2


def handler(_event: dict[str, Any], _context: Any) -> dict[str, Any]:
    periods = _ended_periods(datetime.now(UTC))
    items = _scan_ledger(periods[0][0], periods[-1][1])

    grouped: dict[tuple[datetime, str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        for period_start, period_end in periods:
            if _ts(period_start) <= item["execution_ts"] < _ts(period_end):
                grouped[(period_start, item["account_id"], item["region"])].append(item)

    written_keys = []
    for (period_start, account_id, region), group_items in sorted(grouped.items()):
        period_end = period_start + timedelta(hours=LOOKBACK_HOURS)
        document = ledger.build_evidence_document(
            account_id=account_id,
            region=region,
            ledger_items=sorted(group_items, key=lambda i: (i["execution_ts"], i["finding_id"])),
            period_start=period_start.isoformat(),
            period_end=period_end.isoformat(),
        )
        stamp = f"{period_start:%Y-%m-%d}" if LOOKBACK_HOURS % 24 == 0 else f"{period_start:%Y-%m-%dT%HZ}"
        # periods/: pre-2.2.0 exporters wrote run-date folders directly under
        # remediation-orchestrator/, and a period-start key must not overwrite them.
        key = f"remediation-orchestrator/periods/{stamp}/{account_id}-{region}.json"
        _s3.put_object(
            Bucket=EVIDENCE_BUCKET_NAME,
            Key=key,
            Body=json.dumps(document, indent=2, default=str).encode("utf-8"),
            ContentType="application/json",
        )
        written_keys.append(key)

    return {"documents_written": written_keys, "ledger_items_processed": len(items)}


def _ended_periods(now: datetime) -> list[tuple[datetime, datetime]]:
    """The last EXPORT_PERIODS epoch-aligned periods that ended by ``now``, oldest first."""
    length = timedelta(hours=LOOKBACK_HOURS)
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    last_end = epoch + ((now - epoch) // length) * length
    return [(last_end - n * length, last_end - (n - 1) * length) for n in range(EXPORT_PERIODS, 0, -1)]


def _ts(moment: datetime) -> str:
    # Ledger timestamps are ISO 8601 UTC with a Z or +00:00 suffix and
    # optional fractions; a bound without either compares correctly to both.
    return moment.strftime("%Y-%m-%dT%H:%M:%S")


def _scan_ledger(start: datetime, end: datetime) -> list[dict[str, Any]]:
    table = _dynamodb.Table(LEDGER_TABLE_NAME)

    items: list[dict[str, Any]] = []
    scan_kwargs: dict[str, Any] = {
        "FilterExpression": "execution_ts >= :start AND execution_ts < :end",
        "ExpressionAttributeValues": {":start": _ts(start), ":end": _ts(end)},
    }
    while True:
        response = table.scan(**scan_kwargs)
        items.extend(response.get("Items", []))
        if "LastEvaluatedKey" not in response:
            break
        scan_kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
    return items
