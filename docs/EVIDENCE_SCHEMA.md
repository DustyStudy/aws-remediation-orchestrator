# Evidence export

`export_evidence` runs on a schedule (default: daily) and exports fixed,
closed UTC periods of `evidence_lookback_hours` (default 24, so whole UTC
days, midnight to midnight), aligned to the Unix epoch. Each run exports the
last two periods that have fully ended, writing one JSON document per
`(account, region)` pair that had ledger activity in a period, keyed by the
period's start:

```
s3://<evidence_bucket_name>/remediation-orchestrator/periods/<YYYY-MM-DD>/<account>-<region>.json
```

For a period shorter than a day the folder is `<YYYY-MM-DDTHHZ>` (the
period's start hour), so sub-daily periods don't overwrite each other.

The folder date is the period's start, not the run date. Exporters before
2.2.0 wrote run-date folders directly under `remediation-orchestrator/`
(`remediation-orchestrator/<YYYY-MM-DD>/`, each covering the 24 hours before
that run). Those objects are left as they are; the `periods/` sub-prefix
keeps a period-start key from overwriting a run-date key with the same date.

A period covers ledger entries with `period_start <= execution_ts <
period_end`. Because the periods don't move with the run time, schedule
jitter can't skip or split one. Re-exporting the previous period on the next
run picks up a row written late (a retried step stamped with the time its
state started), and a sub-daily schedule simply rewrites the same documents.
The output is deterministic, so rewriting an unchanged period changes
nothing, `sha256` included. Keep the schedule interval at or below
`evidence_lookback_hours` so every period is exported at least twice.

The document shape matches
[`grc-evidence-automation`](https://github.com/DustyStudy/grc-evidence-automation)'s
own collector output (`schema_version: "1.0"`) - see that repo's
`docs/sample-evidence.json` - specifically so remediation actions taken
here can be ingested into the same compliance evidence pipeline as that
tool's own AWS collectors, rather than living in a format only this repo
understands.

## Example

```json
{
  "account": "123456789012",
  "collected_at": "2026-09-22T00:00:00+00:00",
  "collector": "aws.remediation_orchestrator",
  "controls": {
    "nist_800_53": ["AC-2", "AC-3", "IR-4", "SC-28"]
  },
  "data": {
    "findings_evaluated": 14,
    "remediated": 6,
    "dry_run": 3,
    "blocked_by_guardrail": 1,
    "denied": 1,
    "failed": 0,
    "timed_out": 0,
    "period_start": "2026-09-21T00:00:00+00:00",
    "period_end": "2026-09-22T00:00:00+00:00"
  },
  "findings": [
    {
      "message": "executed: S3 bucket is publicly accessible",
      "resource": "arn:aws:s3:::example-bucket",
      "severity": "high"
    }
  ],
  "provider": "aws",
  "region": "us-east-1",
  "schema_version": "1.0",
  "status": "pass",
  "summary": "14 finding(s) evaluated between 2026-09-21T00:00:00+00:00 and 2026-09-22T00:00:00+00:00; 6 remediated, 3 dry-run, 1 blocked by guardrail, 1 denied, 0 failed, 0 timed out",
  "title": "Automated remediation actions"
}
```

`status` is `"fail"` if any ledger entry in the period failed execution or timed out,
`"pass"` if the period had activity with no failures, and `"info"` if
there was no activity at all - the same three-state convention
`grc-evidence-automation`'s own collectors use.

`sha256` (in the actual output, omitted above for readability) is a hash
of the document's own content, computed the same way that repo computes
it for its collectors - a tamper-evidence check on the evidence itself,
independent of how it's stored.

See `terraform/lambda/common/python/remediation_common/ledger.py`
(`build_evidence_document`) for the exact construction logic, and
`terraform/lambda/export_evidence/handler.py` for how it's invoked on a
schedule.
