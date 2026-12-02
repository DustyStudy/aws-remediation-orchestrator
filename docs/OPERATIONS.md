# Approvals, failures and upgrades

## Submit a decision

1. Sign in to the designated approver profile with
   `aws sso login --profile approver`.
2. Review the finding, its source (`ProductArn`), resource, account and playbook
   in the notification. A source you do not expect, such as this account's own
   `product/<account>/default`, means the finding was imported by a caller
   of `BatchImportFindings`, not raised by GuardDuty or Inspector.
   Opening either link only displays the request.
3. From this repository, run `python scripts/decide.py --profile approver`.
   Paste the signed link at the hidden prompt, then type the decision to confirm.

The helper uses boto3/botocore from the existing requirements; it sends a
SigV4-signed POST, accepts only the standard HTTPS API Gateway decision endpoint,
and does not follow redirects. Signed links stay out of shell history.

The role needs an identity policy granting `execute-api:Invoke` on the
`approval_invoke_arn` Terraform output. Grant this narrowly to designated
approvers in the API's account. This module does not assign organization-wide
approval rights or modify Identity Center permission sets.

## Recover delivery

| Response | Action |
|---|---|
| 200 | Step Functions acknowledged the decision |
| 403 | Check the role permission, signed link and current session |
| 409 | The request is already resolved, expired during submission, or reserved for another decision/actor |
| 410 | Inspect execution history: the task expired or already closed; do not infer which decision won |
| 503 | Retry the same link using the same IAM session; the initial decision remains fixed |

Do not clear a reservation to try the opposite decision. A previous callback
may already have succeeded even when its response was lost. If the original
session is unavailable, investigate history and let the approval time out; start
a new reviewed execution only after confirming no remediation is in progress.

"The same IAM session" means the same assumed-role ARN, session name included.
Identity Center sessions use the sign-in name. A CLI profile that assumes a role
gets a new session name in every process, so set `role_session_name` in that
profile before submitting; a retry under a different name is treated as
another approver.

After a permission fix, expect 503 for several minutes. In the 2026-10-10 live
run a removed IAM deny kept applying to the callback for over four minutes.

## Respond to a workflow alarm

1. Locate the failed, timed-out or aborted execution in Step Functions.
   A timed-out execution ran past `execution_timeout_seconds` (by default the
   approval timeout plus two hours). Expect this from a batch with more than
   five findings waiting for approval at once, which wait in turns.
   `record_timeout` writes a `timed_out` ledger item for each unfinished
   finding shortly after the timeout. If that recording fails, the event arrives
   on the notifications topic instead; reconcile those findings by hand.
2. Set the circuit breaker if repeated failures or unexpected actions are present.
3. Check completed Map iterations, the ledger and SSM automation history.
4. Resolve the dependency/permission error. Reconcile missing records from
   execution history before replaying only the unprocessed findings.
5. Confirm no duplicate playbook is running and restore processing.

CloudWatch metrics are an independent signal and can be delayed. Keep execution
history and CloudTrail accessible to incident responders. Test alarm delivery to
a confirmed subscription after deployment. Notifications can be repeated, and
a ledger outage can stop other unfinished findings in the same batch.

## Upgrade from email-click approvals

This changes the approval API and callback result format.

1. Pause new ingestion (disable the Security Hub EventBridge rule) and set the
   circuit breaker. The breaker alone does not stop ingestion.
2. Drain or explicitly stop existing executions, including pending approvals,
   before replacing the functions and state machine. Old executions retain their
   state-machine definition but call the same unversioned Lambda functions.
3. Review the Terraform plan. Existing Lambda/IAM resource addresses are
   preserved; the plan adds an IAM POST route and three alarms plus their
   notification permissions.
4. Grant the approver permission above and deploy. Run a sandbox approval and
   denial, verify the recorded actor, and test a two-finding batch.
5. Verify failure notifications, then restore ingestion and clear the breaker.

The pending-approval schema adds decision/actor attributes on submission; no
table replacement is needed. Its TTL remains 24 hours; choose an approval
timeout no longer than that. Waiting Map iterations count toward the five
active-finding limit.

## Upgrade to 2.2.0

1. Drain or stop executions waiting for approval first. An execution started
   before the upgrade keeps its old definition, which does not pass the
   approval to the recheck, so its approval is blocked as
   `approval_not_verified` and nothing runs.
2. In org mode, apply modules/playbook-roles in each member account before
   upgrading the hub: the member guardrails role gains `iam:ListUserTags` and
   `iam:ListRoleTags`. Until it has them, the upgraded hub's guardrail check
   fails closed with `AccessDenied` on credential findings from that account
   (and on findings whose resource is an IAM user or role), so none of them
   are remediated.
3. The module now manages the evidence bucket's policy (a deny on requests
   without TLS). Applying it replaces any bucket policy added outside
   Terraform, so merge such statements into the module first or they are lost.
4. Evidence reports move to a new prefix,
   `remediation-orchestrator/periods/<period start>/<account>-<region>.json`,
   and the folder date is now the start of the period the report covers, not
   the date of the run. Reports written before the upgrade stay in their
   run-date folders (`remediation-orchestrator/<run date>/`) and are not
   overwritten. Consumers that read run-date folders must switch to
   `periods/`; see [EVIDENCE_SCHEMA.md](EVIDENCE_SCHEMA.md).
5. `evidence_lookback_hours` is now the length of each fixed UTC evidence
   period, not a look-back window, and must divide 24 or be a multiple of
   24. A value padded for slack (such as 25) is rejected; set it to 24.
6. Expect new `blocked` ledger items: findings aggregated from another region
   (`region_not_served`) and, outside org mode, from another account
   (`account_not_onboarded`). Deploy per region, or use org mode, to act on them.
7. `dry_run` and `ignore` findings no longer count toward the rate limit, so a
   detector burst that only reaches dry-run policies cannot trip the breaker.
8. State machine logs no longer include execution data; use execution history
   for inputs and outputs.

## Verification

```sh
pip install --require-hashes -r requirements-dev.txt
pytest tests -q
ruff check terraform tests scripts
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
terraform -chdir=terraform test
```

The Terraform test uses mocked providers (Terraform 1.7+); it creates no AWS
resources. It checks batch routing, failure paths, actor routing, the IAM-only
submission route and independent alarms. Python regressions cover malformed
batches, read-only GETs, unauthenticated submissions, delivery retry, conflicting
decisions, closed tokens and stable ledger keys.

These checks are not a live deployment record. Run 4 in [PROOF.md](PROOF.md)
is the live record for the approval and batch paths; runs 1 to 3 are evidence
for their recorded versions.
