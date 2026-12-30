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
approvers in the API's account. A new grant can take a few minutes to apply; until
then the API answers `Forbidden` (over two minutes in live run 10). This module does not assign organization-wide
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

IAM changes can take several minutes to propagate, so expect 503 for a while
after you correct a permission. In live run 4 a removed IAM deny kept applying
to the callback for over four minutes.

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
a confirmed subscription after deployment. Mail scanners that follow links can
unsubscribe an email address: confirm it with
`aws sns confirm-subscription --authenticate-on-unsubscribe true`, or subscribe
a chat or ticketing integration. Notifications can be repeated, and a ledger
outage can stop other unfinished findings in the same batch.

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

## Upgrade to 2.3.0

From 2.1 or earlier, follow "Upgrade to 2.2.0" below too.

1. In org mode, apply modules/playbook-roles in each member account before
   upgrading the hub. It adds `<prefix>-patch-automation-role` and lets the
   member execution role pass it. Until then a `PatchWindowsInstance` run in
   that account fails; the other playbooks are unaffected.
2. The trust policy of every playbook automation role now also requires
   `aws:SourceAccount` and `aws:SourceArn` of this account's automation
   executions. If you start these playbooks yourself, keep doing it in the
   account that owns the role.
3. If `enable_wiz_finding_bridge` is on, set `wiz_finding_bridge`, at least
   its `resource_id_field_path`. Without it, every Wiz finding names a
   placeholder resource. Once it is set,
   policies that match those findings start to act: review their modes first.
4. With `enable_lambda_reserved_concurrency = false`, the Wiz bridge function
   gives up its reserved concurrency of 5.
5. Patching is off until you turn it on. Nothing runs `PatchWindowsInstance`
   until you add a policy for it or set up [Patch now](#patch-now).
6. If you run Terraform from a clone, `terraform/.terraform.lock.hcl` is now
   in the repository. Move your own copy aside before you pull, then run
   `terraform init`.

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

## Patch now

Emergency, out-of-band patching of every SSM-managed Windows node in this
account and the member accounts, for example CVE-2026-105519 (IIS RCE).

1. Actions > **Patch now** > Run workflow. Leave **dry_run** on. The job
   waits for a reviewer on the `patch-now` environment, then lists, per
   account and region, the nodes each run would patch and any offline
   Windows nodes it skips. Nothing starts.
2. Run it again with **dry_run** off. The summary lists one SSM Automation
   execution ID per account, region and 50 nodes; follow them in Systems
   Manager > Automation. Each start is also a ledger item (`policy_id`
   `patch_now`, status `InProgress`), so it appears in the evidence export.

- **KB vs baseline.** Give the fix's KB IDs (`KB5070001,KB5070002`) for an
  out-of-band update: the default Windows patch baseline approves updates
  only after 7 days, so `AWS-RunPatchBaseline` skips it. Without KB IDs the
  baseline runs. The per-finding policy passes no KB IDs, so for it add the
  KB to the baseline's approved patches.
- **Waves.** `max_concurrency` (default `10%`) is the wave size, and
  `max_errors` (default `10%`) stops a run once that many nodes fail. Use
  `target_tag` (`Key=Value`) to patch a canary group first.
- **Reboots.** `RebootIfNeeded` restarts the node when the update needs it,
  and IIS is down until it is back. `NoReboot` leaves the fix pending, and
  the node stays vulnerable until its next reboot.
- **Not covered:** servers SSM does not manage, nodes not `Online`, and
  regions without this deployment's shared document.
- **Unmanaged report.** Every run, dry run included, lists per account and
  region the Windows EC2 instances (pending, running, stopping or stopped)
  that SSM does not know at all, under `WINDOWS EC2 NOT MANAGED BY SSM (not
  patched)`, with the total in the summary and a table on the workflow run
  page. These were not patched; the exit code does not change. With
  `target_tag` set, only instances with that tag are listed. To bring them
  under SSM: turn on Default Host Management Configuration (Systems Manager
  > Quick Setup), give private subnets VPC endpoints for `ssm`,
  `ssmmessages` and `ec2messages`, install the agent with your usual
  tooling where it is missing, and run `AWSSupport-TroubleshootManagedInstance`
  on any that still don't register. Until then, the
  `IsolateCompromisedInstance` playbook works on them: it uses EC2 APIs, not
  the agent.
- The run refuses while the circuit breaker (`/<prefix>/paused`) is `true`,
  and checks it again before every start: tripping it mid-run stops the
  remaining starts, which the summary lists as not started. As in the
  pipeline, a missing parameter counts as not paused.
- EC2 instances tagged `do-not-remediate=true` are excluded and listed. The
  tag is checked again before every start: if a node in a batch has gained
  it, that batch is not started and the run fails; start a new run. Tagging
  a node does not stop an execution that has already started; cancel it in
  Systems Manager.
  Hybrid nodes (`mi-*`) can't be checked that way, so they are skipped and
  listed too.
- A patch run started from an approved or `auto` finding can outlive the
  ledger's polling. Its ledger item then stays `InProgress (still running at
  poll deadline)`; read the Automation execution for the result.
- Each start carries a client token from the run ID (`GITHUB_RUN_ID` or
  `--run-id`) and its nodes, so re-running the same workflow run doesn't
  start the same nodes twice or write a second ledger row. A failed start is
  listed and the remaining batches still start.

Setup: repository variables `PATCH_NOW_ROLE_ARN`, `AWS_REGION` (the hub
region), `PATCH_NOW_ACCOUNTS` (comma-separated member account IDs) and
optionally `NAME_PREFIX`; and a `patch-now` environment
(Settings > Environments) with:

- at least one required reviewer;
- "Prevent self-review" on, so the person who starts a run can't approve it;
- deployment branches set to selected branches, `main` only.

AWS enforces these only through the role's trust, so ship the role with
the module: set `patch_now_github_repository = { owner = "<owner>", name = "<repo>" }` in the
hub. It creates `<prefix>-patch-now-role`, trusted only for the GitHub
OIDC subject `repo:<owner>/<repo>:environment:patch-now` with audience
`sts.amazonaws.com`, so only a job in that environment (after its
reviewer and branch checks) can assume it. The account must already have
the `token.actions.githubusercontent.com` OIDC identity provider. Set
`PATCH_NOW_ROLE_ARN` to the `patch_now_role_arn` output.

GitHub puts numeric IDs in the subject
(`repo:<owner>@<owner id>/<repo>@<repo id>:environment:patch-now`) for every
repository created after July 15, 2026, and for one renamed, transferred or
opted in since. For those, also set `owner_id` and `repository_id`, or the
role refuses the workflow. To see which form a repository uses, and its IDs:

```sh
gh api repos/<owner>/<repo>/actions/oidc/customization/sub --jq .sub_claim_prefix
```

Run it from a **private** repository: the job log and summary show account
and instance IDs, and anyone can read a public repository's logs. If your
organization customizes the OIDC subject claim template, the subject
differs; manage the role yourself and set `patch_now_role_arn` instead,
keeping the same environment condition. When the role ARN's partition is
`aws-us-gov`, the workflow sets `AWS_USE_FIPS_ENDPOINT=true`.

Either way, the OIDC role, in the hub account, needs (the module's role
has exactly these) `ssm:GetParameter` on the circuit
breaker and `kms:Decrypt` on the data key, `dynamodb:Query` and `dynamodb:PutItem` on the ledger
table (and the data key for it), `ssm:DescribeInstanceInformation`,
`ec2:DescribeInstances`, `ssm:StartAutomationExecution` on the
`PatchWindowsInstance` document and `automation-execution/*`,
`iam:PassRole` on the patch automation role, and `sts:AssumeRole` on each
member's `<prefix>-member-patch-now-role`. Set the hub's
`patch_now_role_arn` to it and reapply `modules/playbook-roles` in the
members, which creates that role there.

## Verification

```sh
pip install --require-hashes -r requirements-dev.txt
pytest tests -q
ruff check terraform tests scripts
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
terraform -chdir=terraform test
```

Or run them all at once. These are the commands the two required CI jobs in
`.github/workflows/lint-and-scan.yml` run on every push and pull request:

```sh
bash scripts/check.sh            # everything below, quiet on success
bash scripts/check.sh python     # compileall, ruff, pytest (Python 3.12)
bash scripts/check.sh terraform  # terraform fmt, init, validate, test (Terraform 1.17.2)
```

`terraform init` downloads the AWS, archive and random providers from the
registry; nothing calls AWS. TFLint and Checkov run in CI only, in the
Terraform job. `security-scan.yml` (Gitleaks, Trivy, zizmor) and `codeql.yml`
run alongside. `.github/CODEOWNERS` lists the risky paths.

The Terraform test uses mocked providers (Terraform 1.7+); it creates no AWS
resources. It checks batch routing, failure paths, actor routing, the IAM-only
submission route and independent alarms. Python tests cover malformed
batches, read-only GETs, unauthenticated submissions, delivery retry, conflicting
decisions, closed tokens and stable ledger keys.

These checks are not a live deployment record. Run 4 in [PROOF.md](PROOF.md)
is the live record for the approval and batch paths, and run 10 for a narrowly
scoped approver; runs 1 to 3 are evidence for their recorded versions.
