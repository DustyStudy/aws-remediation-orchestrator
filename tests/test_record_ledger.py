from unittest.mock import MagicMock

import pytest
from test_ledger import FINDING


def test_retry_preserves_the_ledger_record_key(load_module):
    module = load_module("terraform/lambda/record_ledger/handler.py", LEDGER_TABLE_NAME="ledger", NOTIFICATION_TOPIC_ARN="topic")
    module._dynamodb = MagicMock()
    module._sns = MagicMock()
    event = {"finding": FINDING, "outcome": "skipped", "timestamp": "2026-10-09T12:00:00Z"}
    first = module.handler(event, None)["ledger_item"]
    second = module.handler(event, None)["ledger_item"]
    assert first["execution_ts"] == second["execution_ts"] == event["timestamp"]


def test_the_workflow_execution_is_stored_on_the_item(load_module):
    module = load_module("terraform/lambda/record_ledger/handler.py", LEDGER_TABLE_NAME="ledger", NOTIFICATION_TOPIC_ARN="topic")
    module._dynamodb = MagicMock()
    module._sns = MagicMock()
    arn = "arn:aws:states:us-east-1:123456789012:execution:remediation-orchestrator:run-1"
    event = {"finding": FINDING, "outcome": "skipped", "timestamp": "2026-10-09T12:00:00Z"}

    assert module.handler({**event, "workflow_execution_arn": arn}, None)["ledger_item"]["workflow_execution_arn"] == arn
    # An execution started before the upgrade passes none; the item omits it.
    assert "workflow_execution_arn" not in module.handler(event, None)["ledger_item"]


def _ledger_handler(load_module):
    module = load_module("terraform/lambda/record_ledger/handler.py", LEDGER_TABLE_NAME="ledger", NOTIFICATION_TOPIC_ARN="topic")
    module._dynamodb = MagicMock()
    module._sns = MagicMock()
    return module


def test_subject_drops_characters_sns_rejects(load_module):
    module = _ledger_handler(load_module)
    event = {"finding": {**FINDING, "title": "line one\nline two\x00 " + "x" * 200},
             "outcome": "skipped", "timestamp": "2026-10-09T12:00:00Z"}

    module.handler(event, None)

    subject = module._sns.publish.call_args.kwargs["Subject"]
    assert subject.startswith("[skipped] line one line two ")
    assert all(" " <= char <= "~" for char in subject)
    assert len(subject) < 100


def test_ledger_item_is_written_before_a_failed_publish(load_module):
    module = _ledger_handler(load_module)
    module._sns.publish.side_effect = RuntimeError("sns down")
    event = {"finding": FINDING, "outcome": "skipped", "timestamp": "2026-10-09T12:00:00Z"}

    with pytest.raises(RuntimeError):
        module.handler(event, None)
    module._dynamodb.Table.return_value.put_item.assert_called_once()
