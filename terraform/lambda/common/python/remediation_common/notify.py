"""SNS helpers shared by the functions that publish notifications."""
from __future__ import annotations

import re

# SNS rejects a Subject with line breaks or control characters, or of 100
# characters or more. Finding titles come from whoever imported the finding,
# so keep printable ASCII only (as wiz_webhook_bridge does) - otherwise one
# crafted title fails the publish and, with it, the state machine step.
_NON_SUBJECT_CHARS = re.compile(r"[^\x20-\x7e]+")
SUBJECT_MAX_LENGTH = 99


def subject(text: str) -> str:
    return _NON_SUBJECT_CHARS.sub(" ", text).strip()[:SUBJECT_MAX_LENGTH].rstrip() or "Notification"
