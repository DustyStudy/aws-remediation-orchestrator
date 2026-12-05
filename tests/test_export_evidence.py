import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

HANDLER = "terraform/lambda/export_evidence/handler.py"
KEY = "remediation-orchestrator/periods/2026-09-21/123456789012-us-east-1.json"


def row(ts, finding_id="f-1"):
    return {
        "finding_id": finding_id, "execution_ts": ts, "account_id": "123456789012", "region": "us-east-1",
        "outcome": "executed", "title": "t", "resource_arn": "arn:aws:s3:::b", "resource_type": "AwsS3Bucket",
        "severity_label": "HIGH", "nist_controls": ["SC-7"],
    }


@pytest.fixture
def export(load_module):
    def _export(rows, now, lookback_hours="24"):
        module = load_module(
            HANDLER, LEDGER_TABLE_NAME="ledger", EVIDENCE_BUCKET_NAME="bucket", LOOKBACK_HOURS=lookback_hours
        )

        def scan(**kwargs):
            # Emulate the filter: string comparison on execution_ts, as DynamoDB does.
            values = kwargs["ExpressionAttributeValues"]
            low, high = values.get(":start", values.get(":cutoff")), values.get(":end", "~")
            return {"Items": [r for r in rows if low <= r["execution_ts"] < high]}

        module._dynamodb = MagicMock()
        module._dynamodb.Table.return_value.scan.side_effect = scan
        module._s3 = MagicMock()
        module.datetime = MagicMock(wraps=datetime)
        module.datetime.now.return_value = now
        module.handler({}, None)
        return {call.kwargs["Key"]: json.loads(call.kwargs["Body"]) for call in module._s3.put_object.call_args_list}

    return _export


def test_jittered_runs_export_the_same_closed_day(export):
    rows = [row("2026-09-21T00:00:00.000Z"), row("2026-09-21T23:59:59.999Z", "f-2"),
            row("2026-09-22T00:00:00+00:00", "f-3")]
    early = export(rows, datetime(2026, 9, 22, 5, 59, 58, tzinfo=UTC))
    late = export(rows, datetime(2026, 9, 22, 6, 0, 3, tzinfo=UTC))

    assert early[KEY] == late[KEY]
    data = early[KEY]["data"]
    assert data["findings_evaluated"] == 2
    assert (data["period_start"], data["period_end"]) == ("2026-09-21T00:00:00+00:00", "2026-09-22T00:00:00+00:00")
    # The day still in progress is never exported.
    assert not any("2026-09-22" in key for key in early)


def test_a_late_written_row_is_exported_by_the_next_run(export):
    first = export([], datetime(2026, 9, 22, 0, 0, 5, tzinfo=UTC))
    # Written after that run, stamped with the previous day's EnteredTime.
    second = export([row("2026-09-21T23:59:59.900Z")], datetime(2026, 9, 23, 0, 0, 5, tzinfo=UTC))

    assert first == {}
    assert second[KEY]["data"]["findings_evaluated"] == 1


def test_sub_daily_periods_are_keyed_by_their_start_hour(export):
    rows = [row("2026-09-21T07:30:00Z"), row("2026-09-21T13:00:00Z", "f-2")]
    written = export(rows, datetime(2026, 9, 21, 18, 10, tzinfo=UTC), lookback_hours="6")

    assert sorted(written) == [
        "remediation-orchestrator/periods/2026-09-21T06Z/123456789012-us-east-1.json",
        "remediation-orchestrator/periods/2026-09-21T12Z/123456789012-us-east-1.json",
    ]
