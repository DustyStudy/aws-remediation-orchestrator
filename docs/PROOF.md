# Proof that aws-remediation-orchestrator works

> Runs 1 to 3 predate the IAM-authenticated POST approval flow and batch Map
> processing; the email clicks they describe refer to that older version.
> Runs 4 to 12 cover the current flow. Use [OPERATIONS.md](OPERATIONS.md) for
> submissions and upgrades.

Twelve live runs against real AWS accounts, each checked against AWS's own
records (Step Functions history, DynamoDB, SSM Automation, CloudTrail)
rather than only the tool's output. Account IDs are masked.

- [Run 12 (2026-12-23)](#run-12-2026-12-23-the-wiz-bridge-and-patch-now):
  Wiz issues reached playbooks in the hub and, once approved, a member
  account. The patch-now workflow signed in from GitHub and installed real
  Windows updates. **Found four defects**, all fixed.
- [Run 11 (2026-12-23)](#run-11-2026-12-23-aws-govcloud): AWS GovCloud. The
  run 10 code, one hub and one member. Every earlier claim that was repeated
  held, and the evidence export matched the ledger.
- [Run 10 (2026-12-23)](#run-10-2026-12-23-the-scoped-approver-the-post-run-9-fixes-event-size-and-cost):
  what the earlier runs left open, on `main` after 2.2.0. An approver role
  holding one permission, the fixes made after run 9, one finding per
  Security Hub event, timeout records for a seven-finding batch, and cost.
- [Run 9 (2026-12-05)](#run-9-2026-12-05-the-220-release-candidate):
  the 2.2.0 candidate. IAM-signed approve, deny and timeout, the bucket
  owner check, dry-run findings left out of the rate limit, and evidence
  under `periods/`, across a hub and two members.
- [Run 8 (2026-11-24)](#run-8-2026-11-24-the-overall-execution-time-limit):
  the 2.1.0 release. An execution still waiting for approval at its time
  limit was stopped as `TIMED_OUT` without remediating, and the
  `ExecutionsTimedOut` alarm notification arrived 34 seconds later.
- [Run 7 (2026-11-24)](#run-7-2026-11-24-a-finding-burst-through-lambda-throttling):
  the 2.0.1 release. A burst of 500 findings against a Lambda concurrency
  limit of 10 was throttled 2,155 times, and every execution still
  succeeded, with one ledger item per finding.
- [Run 6 (2026-11-24)](#run-6-2026-11-24-inspector-cve-routing-and-failure-alarms):
  the released 2.0.0. A real Amazon Inspector CVE finding matched a CVE
  rule and, once approved, isolated the instance. The aborted and failed
  execution alarms reached a queue through the encrypted topic. **Found
  that a burst of Inspector findings overwhelms a low Lambda concurrency
  limit.**
- [Run 5 (2026-11-24)](#run-5-2026-11-24-guardrail-recheck-product-filter-and-bedrock-api-keys):
  the release candidate. A circuit breaker set while an approval waited
  stopped the approved playbook, a self-imported copy of a GuardDuty
  finding no longer matched a GuardDuty-only rule, and a Bedrock API key was
  deactivated.
- [Run 4 (2026-10-10)](#run-4-2026-10-10-iam-authenticated-approval-delivery-recovery-and-a-batch):
  the IAM-authenticated approval flow. A decision whose delivery failed was
  retried and delivered once, the opposite decision was refused meanwhile,
  and one execution processed three findings, one of them malformed.
- [Run 3 (2026-10-07)](#run-3-2026-10-07-the-iam-user-and-instance-playbooks-deny-and-timeout):
  the three playbooks run 2 could not reach (compromised credentials,
  stale access keys, instance isolation), each changing real resources in
  a member account, plus a denied and a timed-out approval.
- [Run 2 (2026-10-04)](#run-2-2026-10-04-org-mode-auto-remediation-and-guardrails):
  org mode across four accounts of a real AWS organization. Auto and
  approved playbooks changed real resources in three accounts, and every
  guardrail fired. **Found two defects in released code**, both fixed.
- [Run 1 (2026-09-22)](#run-1-2026-09-22-single-account-pipeline-and-approval):
  one account. The finding pipeline, the policy fallback and the
  approval gate with a real email click.

## Run 12 (2026-12-23): the Wiz bridge and patch now

`examples/org-mode` with a hub and two member accounts in `us-east-1`, with
the Wiz bridge and the patch-now role turned on (168 resources). Four Windows
Server 2022 instances from a September image were the targets.
[`live_test_intake.py`](../examples/org-mode/live_test_intake.py) sent the
webhook deliveries, and the `patch-now.yml` workflow ran on GitHub. Everything
was destroyed afterwards. All evidence is in
[`proof/run-12.json`](proof/run-12.json).

### What was tested

| | |
|---|---|
| **Code** | Run 10's, plus the four fixes under "What running it for real found" |
| **Wiz payloads** | Made up, in the shape the bridge's field paths were set to |
| **Workflow** | Run from a private copy of the workflow and its script, because its log shows account and instance IDs. The `patch-now` environment had no reviewer |
| **Instances** | One in the hub for the patch baseline; in member-a one for a named KB, one tagged `do-not-remediate`, and one not managed by SSM |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | A wrong webhook token is refused | **Proven** | HTTP 401, no finding in Security Hub |
| 2 | An issue below the minimum severity is dropped | **Proven** | HTTP 200, no finding |
| 3 | A Wiz issue on a bucket reaches the S3 playbook | **Proven** | `executed`; Block Public Access on |
| 4 | The same issue sent twice is one finding and one run | **Proven** | One Security Hub finding, one ledger item |
| 5 | A CVE on a listed member's instance is patched there, and only after approval | **Proven** | The policy said `auto`; the ledger shows `approval_required`, `mode_forced_by` `rerouted_finding`. Once approved, `PatchWindowsInstance` ended `Success` in member-a |
| 6 | An instance in an account that is not listed is not acted on | **Proven** | Resource type `Other`, default policy, `dry_run` |
| 7 | A replaced token stops the old URL | **Proven** | Six minutes after the change: old token 401, new token 200 |
| 8 | The workflow signs in through OIDC as the shipped role | **Proven** | The role trusts only the repository's `patch-now` environment, by the subject with both numeric IDs |
| 9 | A dry run lists targets, skips tagged nodes and reports unmanaged ones | **Proven** | One node each in the hub and member-a, one skipped, one reported |
| 10 | A tripped circuit breaker stops a patch run | **Proven** | The workflow failed with "nothing started" |
| 11 | Named KBs are installed | **Proven** | KB5139776 went from `Missing` to `Installed` in under three minutes |
| 12 | Rerunning a workflow run starts nothing twice | **Proven** | The same Automation execution ID, one ledger item |
| 13 | With no KB the patch baseline is installed | **Proven** | KB5139776 and KB5143584 went from `Missing` to `Installed` in 24 minutes |

### What running it for real found

Four defects, all fixed before or during the run and covered by Terraform tests:

- **The Wiz bridge could not be configured from the root module.** Its field
  paths had no variable, so every finding named a placeholder resource.
- **The bridge ignored `enable_lambda_reserved_concurrency = false`.**
- **The patch-now role refused repositories created after July 15, 2026**,
  whose OIDC subject carries the owner and repository IDs.
- **The patch-now role and the members could not be created in one apply.**

Also seen:

- **A long patch run outlives the ledger's polling.** The approved patch took
  18 minutes, and its ledger item still says `InProgress (still running at
  poll deadline)`. Read the Automation execution for the result.
- **Deploying again within seven days of a destroy fails** on the approval
  signing secret, whose name stays reserved during its recovery window. The
  old secret had to be deleted without recovery first. Restoring it does not
  work, because its key is pending deletion.

### What this run does not prove

- **The payload a real Wiz tenant sends.**
- **The environment's reviewer, prevent-self-review and branch settings**,
  which are GitHub's to enforce.
- **Waves and the error limit** (`max_concurrency`, `max_errors`) on more than
  one node, and `NoReboot`.
- **GovCloud** for either feature.

### What it left behind

The approval signing secret and the Wiz webhook secret are in their Secrets
Manager recovery windows, and the three customer managed keys are pending
deletion. A read of the three accounts found nothing else with the run's
names.

## Run 11 (2026-12-23): AWS GovCloud

The run 10 code in the `aws-us-gov` partition, `us-gov-west-1`, with one hub
and one member account (136 resources). The run repeats the checks of runs 9
and 10 and the playbook checks of run 3. Everything was destroyed afterwards.
All evidence is in [`proof/run-11.json`](proof/run-11.json).

### What was tested

| | |
|---|---|
| **Configuration** | `examples/org-mode` with the second member removed and `use_fips_endpoint = true` on both providers. The test scripts used FIPS endpoints too |
| **Turned on for the run** | Security Hub in both accounts, with the hub as administrator by invitation, and GuardDuty in the member. All were off before and are off again |
| **Scripts** | `live_test.py`, `live_test_gaps.py` and `live_test_playbooks.py`, with the same faults and direct starts as run 10 |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | The deployment works in GovCloud | **Proven** | The plan held no commercial ARN or region; 136 resources applied and later destroyed |
| 2 | All 13 claims of [run 10](#run-10-2026-12-23-the-scoped-approver-the-post-run-9-fixes-event-size-and-cost) hold | **Proven** | The same checks with the same results, on claim 13 for the roles used here |
| 3 | The S3 and security group playbooks fix real resources | **Proven** | Block Public Access turned on in both accounts. World-open 22 and 5432 were removed; 443 and the internal 22 rule stayed |
| 4 | The denylist tag blocks, and a real GuardDuty sample reaches the default policy | **Proven** | `blocked`, bucket unchanged; `dry_run` |
| 5 | The key, stale-key and isolation playbooks work | **Proven** | The compromised and the stale key are `Inactive`, and the exempt user's key is still `Active`. The instance was snapshotted and moved to a group with no rules |
| 6 | Deny and timeout are recorded and run nothing | **Proven** | Both `denied`: one by the caller's IAM identity, one by `system (approval timed out)` |
| 7 | The evidence export covers the ended period | **Proven** | 49 findings in four documents for 15:00 to 16:00 UTC, equal to the 49 ledger rows |

### What this run does not prove

- **FIPS endpoints inside the Lambda functions.** The deployment does not set
  them (X2 in the [release checklist](../RELEASE_CHECKLIST.md)); only
  Terraform and the test scripts used them.
- **More than one member account, `us-gov-east-1`, the Wiz bridge and patch
  now** in GovCloud.
- **GovCloud prices.** Cost Explorer was not available there.

### What it left behind

The approval signing secret and two customer managed keys, all scheduled for
deletion. A read of both accounts found nothing else with the run's names.

## Run 10 (2026-12-23): the scoped approver, the post-run-9 fixes, event size and cost

The same `examples/org-mode` hub and two member accounts, in `us-east-1`, at
`2754835` on `main` (148 resources). That is newer than the `v2.2.0` tag: it
has most of the changes released in 2.3.0.
[`live_test_gaps.py`](../examples/org-mode/live_test_gaps.py) covers the
main items runs 1 to 9 listed as not proven. Everything was destroyed afterwards. All
evidence is in [`proof/run-10.json`](proof/run-10.json).

### What was tested

| | |
|---|---|
| **Policies** | Only the dry-run `default` was seeded, so no real finding could start a playbook. The script added five policies matching `live-test/` generator IDs and removed them afterwards |
| **Approver** | `live-test-approver`, a hub role whose only permission was `execute-api:Invoke` on the `approval_invoke_arn` output |
| **Variables** | The example's, with `approval_timeout_seconds = 900` |
| **Submitted by** | The script, through `scripts/decide.py`'s `submit`, not a person at its prompt |
| **Fault** | As in run 4: a temporary deny of `states:SendTaskSuccess` on the callback's role |
| **Started directly** | Three executions were started with `StartExecution` and an event shaped like Security Hub's: the other-region finding, the finding from an account that is not onboarded (a made-up account ID), and the seven-finding batch |
| **Shortened limit** | As in run 8, the deployed state machine's `TimeoutSeconds` was changed to 120 for one execution, then restored to 8,100 |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | `execute-api:Invoke` on `approval_invoke_arn` is enough to approve | **Proven** | The scoped role's Approve returned HTTP 200. Ledger `executed`, `decided_by` `live-test-approver/approver-one`; `RevokeRoleSessions` `Success` in member-a |
| 2 | A role without that grant is refused by IAM | **Proven** | HTTP 403 `Forbidden`; the pending request was unchanged |
| 3 | The scoped role can do nothing else that was tried | **Proven** | Reading the ledger, listing executions and reading the circuit breaker: `AccessDeniedException` |
| 4 | A reserved decision cannot be retried by another session of the same role | **Proven** | With delivery blocked, `approver-one` got 503 and reserved the decision; the same Approve from `approver-two` got 409; `approver-one` then delivered it |
| 5 | Security Hub sends one finding per event | **Proven** | 12 findings imported in one `BatchImportFindings` call started 12 executions with one finding each. AWS [documents this](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-cwe-integration-types.html) for imported findings and for custom actions |
| 6 | A bare bucket name of type `Other` honors `do-not-remediate` (F32) | **Proven** | The tagged bucket: `blocked`, `resource_tagged_do_not_remediate`, still unchanged. The untagged one: `executed`, Block Public Access on |
| 7 | This deployment's S3 document named by ARN still gets `AccountId` (F33) | **Proven** | The member-a automation ran with `AccountId` = member-a, `Success` |
| 8 | An external document sharing the S3 document's suffix gets no `AccountId` (F33) | **Proven** | It declares no such parameter, which SSM would reject; `Success` with `ResourceArn` and `FindingId` only |
| 9 | The stale-key playbook refuses an ARN with no partition (F34) | **Proven** | Started directly with `arn::iam::...`: `Failed`, "is not an IAM user ARN" |
| 10 | `do-not-remediate` on an IAM role stops the playbook | **Proven** | `blocked`, `principal_tagged_do_not_remediate`, both when the finding names the role's credentials and when the role is the resource. The role gained no policy |
| 11 | Findings from another region and from an account that is not onboarded are blocked | **Proven** | `region_not_served` and `account_not_onboarded` |
| 12 | Every finding of a timed-out execution gets a ledger item, including ones that never started (2.1.1) | **Proven** | Seven findings needing approval in one execution: five waited, two never entered the Map, and all seven are `timed_out` |
| 13 | The playbook roles' `SourceAccount` and `SourceArn` trust conditions work (2.3.0) | **Proven for three of seven roles** | The S3 and session-revocation playbooks in member-a and the stale-key playbook in the hub all assumed their roles |

### Cost

List prices are for `us-east-1`, read from the AWS Price List API on
2026-12-23. The Automation step price is the billed rate: 11 steps cost
$0.022 in member-a on run 9's day.

| Fixed, per month | |
|---|---|
| Two customer managed keys, at $1.00 per key version (rotation adds versions) | $2.00 |
| One Secrets Manager secret | $0.40 |
| Three CloudWatch alarms | $0.30 |
| **Total, hub account** | **$2.70** |

| Per finding | Billed state transitions | Automation steps | About |
|---|---|---|---|
| Blocked | 9 | 0 | $0.0002 |
| Dry run | 10 | 0 | $0.00025 |
| `auto`, S3 playbook | 12 | 3 | $0.0063 |
| Approved, session revocation | 16 | 2 | $0.0044 |

A thousand dry-run findings cost about $0.25. Transitions cost $0.000025 each
and include the execution's start and end, which AWS
[also bills](https://aws.amazon.com/step-functions/pricing/). Automation steps
cost $0.002 each. Lambda adds about $0.00002 per finding at this run's average
durations.

**What run 9 was billed.** On 2026-12-05 Cost Explorer shows $0.0385 for SSM
Automation (19 steps and script time) and $0.0028 for the test instance and
its public address: **about four cents** across the three accounts. Its 234
state transitions, 103 Lambda requests and 15 GB-seconds in the hub were
billed at zero (free tier); at list price they are under one cent.

### What running it for real found

No defect in the released code: every claim held.

- **A new approver grant took over two minutes to apply.** API Gateway kept
  answering `Forbidden` for more than two minutes after the policy was
  attached. The script's first version gave up, and its request timed out as
  a denial. The rerun, with the grant in place, passed.
- **A removed deny again kept applying for over four minutes** (16 further
  503 responses), as in run 4.
- The account ID check in `live_test.py` rejected a UUID ending in twelve
  digits. It now ignores UUIDs.

### What this run does not prove

- **The Wiz bridge, and patch now** (2.3.0). Run 12 covers them.
- **Cross-region aggregation and a real account outside the deployment** as
  the source of claim 11 in this version. Run 2 showed the latter with a
  delivered finding.
- **An Identity Center permission set as the approver.** The approver was an
  IAM role.
- **Cost not itemized above:** KMS and DynamoDB requests, S3, logs, X-Ray and
  notifications. This run's own bill had not settled.
- **GovCloud** (run 11 covers it), **and other commercial regions.**

### What it left behind

The approval signing secret is in its Secrets Manager recovery window and
the customer managed keys are pending deletion. A read of the three accounts
found nothing else with the run's names.

## Run 9 (2026-12-05): the 2.2.0 release candidate

The same `examples/org-mode` hub and two member accounts, in `us-east-1`, at
`788a88c`, the untagged 2.2.0 candidate on `main` (148 resources). The
management account hosted only the StackSet that creates the test users.
Everything was destroyed afterwards. All evidence is in
[`proof/run-9.json`](proof/run-9.json).

### What was tested

| | |
|---|---|
| **Variables** | The example seed (`approval_timeout_seconds = 600`, `stale_key_max_age_days = -1`) |
| **Scripts** | `live_test.py` (setup, auto, approval, breaker, collect, cleanup), then `live_test_playbooks.py` with `--management` |
| **Approver** | The hub profile, submitting with `scripts/decide.py` |
| **Evidence export** | Run once by hand with `LOOKBACK_HOURS` set to 1 on the sandbox function only, so the last ended UTC hour could be exported without waiting a day |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | Auto policies remediate in the hub and a member, and the denylist blocks | **Proven** | S3 in the hub and member-a, open SSH in member-b: `executed`. The tagged bucket: `blocked`, `resource_tagged_do_not_remediate` |
| 2 | A real GuardDuty sample finding falls to the dry-run default | **Proven** | `default`, `dry_run` |
| 3 | The S3 playbook passes the bucket owner (2.2.0) | **Proven** | The member-a automation ran with `AccountId` = member-a; all three steps `Success` |
| 4 | Opening a signed link only displays the request | **Proven** | The browser page said no decision had been submitted |
| 5 | An IAM-signed approval runs the playbook, and the ledger records who decided | **Proven** | `decide.py`: "Decision delivered."; ledger `executed`, `decided_by` the hub role session; `RevokeRoleSessions` `Success`; the role carries `AWSRevokeOlderSessions` |
| 6 | A denied request runs nothing | **Proven** | Ledger `denied`, `decided_by` the hub role session; no automation ran for it |
| 7 | An unanswered request times out as a denial | **Proven** | Ledger `denied`, `decided_by` `system (approval timed out)` |
| 8 | The credential, stale-key and isolation playbooks work | **Proven** | `DisableCompromisedCredentials`, `DeactivateStaleAccessKeys` (twice), `IsolateCompromisedInstance`: `executed`, automation `Success` |
| 9 | Dry-run findings don't spend the rate limit or trip the breaker (2.2.0) | **Proven** | Seven findings on a dry-run policy limited to 2 an hour: all `dry_run`; the pause parameter stayed `false` |
| 10 | Evidence is exported under `periods/` (2.2.0) | **Proven** | Three documents under `periods/2026-12-05T19Z/`, one per account, counts matching the ledger (21 items) |

### What running it for real found

- **Both test scripts create `live-test-victim-role`.** `live_test_playbooks.py
  setup` fails if `live_test.py cleanup` has not run first. Run the scripts
  one after the other, each through its own cleanup.
- **`live_test.py breaker` predates 2.2.0.** Its findings fall to a dry-run
  policy, which 2.2.0 no longer counts, so it now shows claim 9 and no
  longer trips the breaker.
- The first `terraform destroy` stopped when the `hashicorp/random` plugin
  did not respond; a second run destroyed everything.

### What this run does not prove

The do-not-remediate tag on an IAM principal, the `region_not_served` and
`account_not_onboarded` blocks, and the approval delivery recovery
(`live_test_approval.py`) were not run; unit tests cover them. The fixes
made after this run (F32-F34 in `RELEASE_CHECKLIST.md`) were not deployed.
Run 10 covers the tag, both blocks and F32-F34.

### What it left behind

The customer managed keys are pending deletion. No other resource with the
run's names is left in the four accounts.

## Run 8 (2026-11-24): the overall execution time limit

The same `examples/org-mode` hub and two member accounts, in `us-east-1`, at
the 2.1.0 release `f28e775` (140 resources). Everything was destroyed
afterwards. All evidence is in [`proof/run-8.json`](proof/run-8.json).

### What was tested

| | |
|---|---|
| **Variables** | The example seed, `approval_timeout_seconds = 600`, and no `execution_timeout_seconds`, so the default applies |
| **Shortened limit** | The module refuses a limit under `approval_timeout_seconds` plus one hour. To avoid an hour-long wait, the deployed state machine's top-level `TimeoutSeconds` was changed from 7,800 to 120 with `update-state-machine`. That was the only change to the definition, and it was made on the sandbox deployment only |
| **Finding** | One approval-required finding on a test role in member-a, which nobody decided |
| **Alarms** | An SQS queue subscribed to the KMS-encrypted notifications topic |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | The default limit is deployed | **Proven** | `describe-state-machine`: top-level `TimeoutSeconds` 7,800 (600 + 7,200). The approval wait has `TimeoutSeconds` 600 |
| 2 | An execution past its limit is stopped, even while it waits for approval | **Proven** | `TIMED_OUT` exactly 120.0 seconds after it started. The last events are `RequestApproval` entered, `TaskSubmitted`, then `ExecutionTimedOut` |
| 3 | A timed-out execution remediates nothing | **Proven** | The member-a role kept no inline or attached policies, and no SSM Automation ran in member-a |
| 4 | `ExecutionsTimedOut` notifies | **Proven** | The alarm went from `OK` to `ALARM` 34 seconds after the timeout, and its notification arrived in the queue |
| 5 | The approval email states the real timeout (2.0.1) | **Proven** | "This request expires in 10 minutes" for `approval_timeout_seconds = 600` |

### What running it for real found

- **A timed-out execution leaves no ledger record.** Step Functions stops
  the execution without running a catch state, so the finding has no
  ledger item, and its pending approval stays unconsumed. The alarm and
  the execution history are the only trace. Fixed after the run (see
  CHANGELOG `[Unreleased]`): a `record_timeout` function now writes a
  `timed_out` ledger item for each such finding. Run 10 proved that fix
  live.

### What this run does not prove

The limit was shortened by hand, so the run does not show the default
7,800-second limit expiring. It shows that Step Functions enforces
whatever top-level limit the definition carries, and run 8's first check
shows that the module deploys the default. A batch with more than five
findings waiting for approval at once was not tested until run 10.

### What it left behind

The approval signing secret is in its Secrets Manager recovery window, as
after runs 5 to 7. No other resource with the run's names or tags is left
in the three accounts.

## Run 7 (2026-11-24): a finding burst through Lambda throttling

The same `examples/org-mode` hub and two member accounts, in `us-east-1`, at
the 2.0.1 release `18f7e74` (142 resources). Everything was destroyed
afterwards. All evidence is in [`proof/run-7.json`](proof/run-7.json).

### What was tested

| | |
|---|---|
| **Policies** | Run 6's seed, plus `burst-test`: `generator_id` `live-test/burst`, `dry_run`, `max_actions_per_hour = 100000`, so the rate limit and circuit breaker could not hide a throttling failure |
| **Quota** | The hub account's Lambda concurrency limit is 10, the limit that broke run 6's Inspector burst |
| **Findings** | 500 synthetic findings imported in the hub with `BatchImportFindings`, 5 calls of 100 back to back, severity `LOW`, each with its own `Id` and an `Other` resource |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | A burst against a low concurrency limit is throttled | **Proven** | Lambda `Throttles` over the window: 2,155 in total (`normalize-finding` 766, `lookup-policy` 526, `check-guardrails` 458, `record-ledger` 405) |
| 2 | Throttled findings are retried, not lost | **Proven** | 500 executions started and 500 `SUCCEEDED`, 0 failed, 0 with `Lambda.TooManyRequestsException`. 82 seconds from the first import to the last execution finishing |
| 3 | Every finding is evaluated once | **Proven** | 500 ledger items with `policy_id` `burst-test`, one per imported finding `Id`, all `dry_run` |
| 4 | A survived burst does not raise the failure alarm | **Proven** | The `ExecutionsFailed` metric was 0 and the alarm only moved from `INSUFFICIENT_DATA` to `OK` |

### What this run does not prove

The burst was synthetic and `dry_run`, so no playbook ran. Run 6's burst
was about 3,000 findings; 500 already produced 2,155 throttles and the
retries absorbed them, but a far larger or longer burst can still exhaust
the 12 attempts. There is still no cap on concurrent executions.

### What it left behind

The approval signing secret is in its Secrets Manager recovery window, as
after runs 5 and 6. The 500 findings were archived (`RESOLVED`). No other
resource with the run's names or tags is left in the three accounts.

## Run 6 (2026-11-24): Inspector CVE routing and failure alarms

The same `examples/org-mode` hub and two member accounts, in `us-east-1`, at
the 2.0.0 release `0740fab` (141 resources). Everything was destroyed
afterwards. All evidence is in [`proof/run-6.json`](proof/run-6.json).

### What was tested

| | |
|---|---|
| **Policies** | The example seed, plus `inspector-run6-cve`: `vulnerability_id` `CVE-2023-0179`, `product = "aws/inspector"`, `resource_type = "AwsEc2Instance"`, `approval_required`, `IsolateCompromisedInstance` |
| **Instance** | A t3.micro in member-a from a January 2023 Amazon Linux 2 AMI, managed by SSM, with no inbound rules. Inspector (EC2 only) was enabled for the run and disabled afterwards |
| **Findings** | Inspector's own findings on that instance. The CVE rule was added after they arrived, so the hub re-sent the real finding with `BatchUpdateFindings` (workflow `NOTIFIED`), which Security Hub emits as an imported-findings event |
| **Alarms** | An SQS queue subscribed to the KMS-encrypted notifications topic. One approval-required execution stopped while it waited; one execution failed by a temporary deny of `lambda:InvokeFunction` on `normalize_finding` |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | A CVE rule matches a real Inspector finding on an EC2 instance | **Proven** | Ledger `inspector-run6-cve`, `approval_required`. The approval request names `Source: …product/aws/inspector` and the CVE |
| 2 | An approved CVE rule isolates the instance | **Proven** | Approve returned HTTP 200 and the ledger is `executed`. `IsolateCompromisedInstance` succeeded in member-a, run by the member execution role. The instance's interface is on the isolation group (no inbound or outbound rules) and its volume was snapshotted |
| 3 | `ExecutionsAborted` notifies | **Proven** | The alarm went to ALARM 2 minutes after `StopExecution` and its notification arrived in the queue |
| 4 | `ExecutionsFailed` notifies | **Proven** | It fired twice: once in the Inspector flood below, and again 1 minute after the controlled failure. Both notifications arrived in the queue |
| 5 | `ExecutionsTimedOut` notifies | Not tested | The state machine set no execution timeout, so it could not fire. 2.1.0 added one, and run 8 proved this alarm |

### What running it for real found

- **A burst of Inspector findings overwhelmed the pipeline.** Inspector
  reported about 3,000 CVEs on the one old instance within minutes, and
  each started an execution. The hub account's Lambda concurrency limit is
  10, so 1,702 executions failed with `Lambda.TooManyRequestsException`
  after the state machine's three retries. Most of the rest were blocked by
  the default policy's rate limit, which tripped the circuit breaker. The
  alarm and the breaker did their jobs, but those findings were not
  evaluated. Accounts at the default limit of 1,000 have far more headroom.
  Longer retries and a cap on concurrent executions are not in this release.
- **The approval request always says it expires in 24 hours.** The text is
  hard-coded in `request_approval`, while this run's
  `approval_timeout_seconds` was 600.

### What it left behind

The approval signing secret is in its Secrets Manager recovery window, as
after run 5. No other resource with the run's names or tags is left in the
three accounts.

## Run 5 (2026-11-24): guardrail recheck, product filter and Bedrock API keys

The same `examples/org-mode` hub and two member accounts as runs 2 to 4, in
`us-east-1`, at revision `68cb528` (141 resources). Everything was destroyed
afterwards. All evidence is in [`proof/run-5.json`](proof/run-5.json).

### What was tested

| | |
|---|---|
| **Policies** | The example seed, plus `gd-product-check` (dry run, `product = "aws/guardduty"`, matching `TTPs/Policy:IAMUser-RootCredentialUsage`). `guardduty-compromised-credentials` was set to `approval_required` |
| **Findings** | GuardDuty-shaped findings imported with `BatchImportFindings` in member-a, and one real GuardDuty sample finding in the hub |
| **Approver** | The hub profile's administrator role, submitting with `scripts/decide.py`'s `submit` function |
| **Test user** | `live-test-bedrock-key` in member-a, with an access key from a StackSet in the management account (an SCP blocks direct creation) and a Bedrock API key created directly |

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | A circuit breaker set while an approval waits stops the approved playbook | **Proven** | Approve returned HTTP 200. The ledger entry is `blocked` with `circuit_breaker_paused` and the approver's session ARN as `decided_by`. No automation ran and the role had no inline policy |
| 2 | With the breaker clear, an approved playbook runs after the recheck | **Proven** | Ledger `executed`. `RevokeRoleSessions` succeeded in member-a, started by the member execution role, and the role carries `AWSRevokeOlderSessions` |
| 3 | A rule with `product` matches the real detector's finding | **Proven** | The GuardDuty sample (`product/aws/guardduty`) matched `gd-product-check` |
| 4 | A self-imported copy cannot match that rule | **Proven** | The same `Types` under the hub's `product/<hub>/default` matched `default`. Importing under `product/aws/guardduty` was refused with `AccessDeniedException` |
| 5 | `DisableCompromisedCredentials` deactivates Bedrock API keys | **Proven** | After approval, the access key and the `bedrock.amazonaws.com` credential went from `Active` to `Inactive`, and the user was tagged |
| 6 | The evidence export covers these outcomes | **Proven** | Two documents: hub (2 dry runs), member-a (2 remediated, 1 blocked) |

### What it left behind

The approval signing secret stays in its Secrets Manager recovery window
after `terraform destroy`. A redeploy with the same name prefix inside that
window fails, as run 3 found (see below).

## Run 4 (2026-10-10): IAM-authenticated approval, delivery recovery and a batch

The same [`examples/org-mode`](../examples/org-mode) deployment as runs 2
and 3, at revision `f2ac7c0`.
[`live_test_approval.py`](../examples/org-mode/live_test_approval.py) sent
the findings, injected the fault and collected the results.
[CASE-STUDY.md](CASE-STUDY.md) walks through the same run with a timeline
and measured durations.

### What was tested

| | |
|---|---|
| **Accounts** | Hub and two member accounts; the finding and the remediation were in the first member account |
| **Resources** | An IAM role with no permissions |
| **Finding** | Imported with `BatchImportFindings` in the member account, shaped like GuardDuty's `InstanceCredentialExfiltration`, then delivered by Security Hub to the hub |
| **Approver** | The hub profile's administrator role, submitting with `scripts/decide.py`'s `submit` function |
| **Fault** | An inline policy on the callback function's role denying `states:SendTaskSuccess`, added before the first submission and removed after it |
| **Batch** | One execution started with `StartExecution`, its input holding two findings for a dry-run policy and one malformed entry |

All evidence is in [`proof/approval-recovery-run.json`](proof/approval-recovery-run.json).

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | A GET on a signed link only displays the request | **Proven** | `approval.steps[0]`: HTTP 200, `No decision has been submitted`; the pending request has no decision and the execution is `RUNNING` |
| 2 | A decision whose delivery fails stays reserved and the execution keeps waiting | **Proven** | `steps[1]`: HTTP 503; the pending request holds `approve` and the approver's ARN with `consumed: false`; execution `RUNNING`. CloudTrail shows the `SendTaskSuccess` call refused |
| 3 | The opposite decision is refused while one is reserved | **Proven** | `steps[2]`: POST Deny from the same approver, HTTP 409; the pending request is unchanged |
| 4 | The same decision can be retried until it is delivered | **Proven** | 14 further attempts returned 503 while the removed deny still applied; the next returned 200 and the request became `consumed: true` |
| 5 | Repeated attempts produce one remediation and one ledger entry | **Proven** | `findings.approval-recovery`: a single ledger entry, `executed`, one automation execution |
| 6 | The approver's identity is recorded | **Proven** | The ledger entry's `decided_by` is the approver's assumed-role ARN (session name masked) |
| 7 | `RevokeRoleSessions` runs in the member account after approval | **Proven** | Automation `Success`, started by `remediation-orchestrator-member-execution-role`; the role carries `AWSRevokeOlderSessions` with the approval time as `aws:TokenIssueTime` |
| 8 | Every finding in a batch is processed | **Proven** | `batch.ledger`: both findings `dry_run`; the execution history enters `CheckSkip` three times |
| 9 | A malformed entry is recorded and does not stop the batch | **Proven** | `rejected:<event id>:2`: `skipped`, `malformed_finding_or_empty_batch`; execution `SUCCEEDED` in 2.1 s |
| 10 | The evidence export includes the run | **Proven** | The member account's document: 3 findings evaluated, 1 remediated, 2 dry-run |

### What running it for real found

No defect in the approval callback or the state machine: every claim held.

- **A removed IAM deny kept applying for four minutes.** Retries returned
  503 from 00:28:31 to 00:32:33 UTC although the fault policy was deleted at
  00:28:30. The decision stayed reserved throughout. The test driver's
  first version stopped retrying after three minutes; it now waits seven.
- **A retry must carry the reserving session name.** The reservation is
  bound to the full assumed-role ARN. A profile that assumes a role gets a
  new session name per process unless `role_session_name` is set, so the
  delivering attempt assumed the role under the original name.
  [OPERATIONS.md](OPERATIONS.md#recover-delivery) now covers this.
- **`live_test_playbooks.py deny` used a GET.** It now submits an
  IAM-signed POST. Run 3's deny claim was proven with the older flow.

### What this run does not prove

- **A person at the `decide.py` prompt.** The driver called its `submit`
  function directly.
- **A retry under a different session name being refused**, and a second
  approver. The DynamoDB condition requires the same ARN; the refusal itself
  was not observed until run 10.
- **A narrowly scoped approver.** The approver was an administrator; the
  `execute-api:Invoke` grant on `approval_invoke_arn` was not exercised on
  its own until run 10.
- **A batch delivered by Security Hub.** Every event so far has held one
  finding; run 10 confirmed that Security Hub sends one per event. More than
  five findings in one execution was also untested until run 10.
- **Policy-lookup, guardrail and ledger-write failures, and the workflow
  alarms firing.** Covered by the mocked Terraform test; the three alarms
  stayed `OK`.
- **The updated `live_test_playbooks.py deny` stage**, and upgrading a
  deployment with executions in flight.
- **Cost, other regions, scale and GovCloud.**

### Reproduce it

1. Deploy `examples/org-mode` as in run 2. Keep `approval_timeout_seconds`
   at 600 or more.
2. `python live_test_approval.py setup --hub <profile> --member-a <profile> --member-b <profile>`
3. Run `send`, `decide`, then `resume`.
4. Run `batch`, then `collect`. It writes `live-test-approval-evidence.json`.
5. Run `cleanup`, then `terraform destroy`.

## Run 3 (2026-10-07): the IAM-user and instance playbooks, deny and timeout

The same [`examples/org-mode`](../examples/org-mode) deployment as run 2:
the hub in the Security Hub delegated administrator account and the
playbook roles in two member accounts, with the organization's service
control policies in force.
[`live_test_playbooks.py`](../examples/org-mode/live_test_playbooks.py)
created the targets and sent the findings. It covers the three playbooks
and the two approval outcomes that run 2 left to unit tests.

### What was tested

| | |
|---|---|
| **Accounts** | Hub and two member accounts |
| **Resources** | Three IAM users with one active access key each, one of them tagged `break-glass`; a running `t3.nano` in the default security group; an IAM role with no permissions |
| **How the users were created** | This organization's SCPs deny IAM users and access keys in member accounts to everyone but a few exempt roles. A service-managed StackSet from the management account created the users, so no secret access key ever left CloudFormation |
| **Findings** | Imported with `BatchImportFindings` in the account that owns the resource, shaped like GuardDuty's and Security Hub's own, then delivered by Security Hub to the hub |
| **Policy modes** | The three playbooks ran in `auto`, so the run needed nobody to approve them; run 2 covers approval. `approval_timeout_seconds` was 600 |
| **Stale-key threshold** | `stale_key_max_age_days = -1`. An access key cannot be backdated, so the threshold was lowered until a key created minutes earlier counted as stale. The age arithmetic is covered by unit tests |

All evidence is in [`proof/playbooks-run.json`](proof/playbooks-run.json).

### Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | `DisableCompromisedCredentials` deactivates the user's keys and tags the user, in a member account | **Proven** | `compromised-credentials`: `executed`, automation `Success`, started by `remediation-orchestrator-member-execution-role` in the member account. The key went from `Active` to `Inactive` and the user carries `CompromisedCredentials` and `RemediationFindingId` |
| 2 | The user is taken from the finding's access-key details, not from the resource ID | **Proven** | The finding's resource ID was an access key ID, as in a real GuardDuty finding; the user named in `PrincipalName` is the one that changed |
| 3 | `DeactivateStaleAccessKeys` deactivates a stale key | **Proven** | `stale-keys-stale`: `executed`, automation `Success`; the key is `Inactive` |
| 4 | A user carrying the exempt tag is skipped | **Proven** | `stale-keys-exempt`: the automation ran with the same threshold and succeeded, and the key is still `Active` |
| 5 | `IsolateCompromisedInstance` tags, snapshots and isolates a running instance | **Proven** | `compromised-instance`, in the second member account: `executed`, automation `Success`. The instance carries `IsolatedForIR` and `IsolationFindingId`; one completed 8 GB snapshot is tagged with the instance ID; the instance's only security group is now the one tagged `incident-response-isolation`, with 0 ingress and 0 egress rules, where it had been `default` |
| 6 | The instance keeps running unless told to stop | **Proven** | Instance state `running`; the `StopInstanceStep` step never left `Pending` |
| 7 | Deny, in org mode, stops the playbook | **Proven** | `approval-denied`: `denied`, `decided_by: human (approval link)`. The callback answered `Denied. The remediation will not run.` |
| 8 | A request nobody answers is recorded as denied when it times out | **Proven** | `approval-timeout`: `denied`, `decided_by: system (approval timed out)`, ten minutes after the request |
| 9 | Neither denied request changed the role | **Proven** | The target role has no inline policies. `RevokeRoleSessions` would have added one |
| 10 | These playbooks work under SCPs that deny IAM user and key creation | **Proven** | The member playbook roles are not exempt from the organization's SCPs. Deactivating a key and tagging a user are not what the SCPs deny, so the playbooks ran with no exemption |

### What running it for real found

No defect in the playbooks, the roles or the pipeline: every claim held on
the first attempt.

One thing about redeploying surfaced. The first `terraform apply` stopped
at the approval signing secret, because the secret from run 2 was still
inside its seven-day recovery window and Secrets Manager will not reuse
the name. Anyone who destroys a deployment and applies it again within a
week meets this. Delete the old secret with
`aws secretsmanager delete-secret --force-delete-without-recovery`, then
apply again.

### What this run does not prove

- **A key that is stale by age.** The threshold was lowered instead; see
  the table above.
- **A fresh key staying active** next to a stale one on the same user.
  Covered by unit tests.
- **Stopping the instance** (`isolation_stop_instance = true`), and an
  instance with more than one network interface or volume.
- **A deny opened by a person.** The test script opened the Deny link it
  read from an SQS subscription to the notifications topic. Run 1 covers
  a person clicking it.
- **Real GuardDuty and Security Hub findings for these playbooks.** The
  findings were imported, with the types and generator IDs AWS documents.
- **Other regions, scale, GovCloud and cost**, as in run 2.

### Reproduce it

1. Deploy `examples/org-mode` as in run 2, with the `terraform.tfvars.example`
   in that folder as it stands: it holds the three playbook policies in
   `auto` mode and the three test settings.
2. `python live_test_playbooks.py setup --hub <profile> --member-a <profile> --member-b <profile>`.
   Add `--management <profile>` if SCPs deny IAM users in member accounts.
3. Run `send`, then `deny`.
4. Wait `approval_timeout_seconds`, then run `collect`. It writes
   `live-test-playbooks-evidence.json` with account IDs masked.
5. Run `cleanup`, then `terraform destroy`.

## Run 2 (2026-10-04): org mode, auto-remediation and guardrails

Deployed with [`examples/org-mode`](../examples/org-mode): the
orchestrator in the organization's Security Hub delegated administrator
account (the hub) and the playbook roles in two member accounts, 133
resources in one `terraform apply`. The organization's own service control
policies were in force in every member account throughout.
[`live_test.py`](../examples/org-mode/live_test.py) created the test
resources and sent the findings.

### What was tested

| | |
|---|---|
| **Accounts** | Hub (Security Hub delegated administrator), two member accounts, and a fourth account in the organization with no roles in it |
| **Resources** | Real, deliberately non-compliant and attached to nothing: three S3 buckets with Block Public Access off, a security group with four ingress rules, an IAM role with no permissions |
| **Findings** | Imported with `BatchImportFindings` in the account that owns the resource, then delivered by Security Hub to the hub. The control findings (S3.8, EC2.13) are shaped like Security Hub's own, because AWS Config is off in this organization. GuardDuty also raised real findings of its own; see claim 1 |
| **Approval** | A real signed link from the notifications topic, opened by a person |

### Claims and evidence

All evidence is in [`proof/org-mode-run.json`](proof/org-mode-run.json).

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | Findings from every account reach the hub | **Proven** | Ledger entries for all four accounts. Besides the imported findings, GuardDuty raised three real `Policy:S3/BucketBlockPublicAccessDisabled` findings about the test buckets in two accounts and a sample finding in a third. All four arrived unprompted and were recorded as `dry_run` |
| 2 | `auto` mode remediates in the hub's own account | **Proven, after a fix** | `s3-hub`: `executed`, automation `Success`; the bucket's four Block Public Access settings went from false to true |
| 3 | `auto` mode remediates in a member account, and the playbook runs there | **Proven, after a fix** | `s3-member`: `executed`. The automation was read back with the member account's own credentials, was started by `remediation-orchestrator-member-execution-role` in that account, and ran the hub's shared document by ARN |
| 4 | `RevokeOpenSshRdpIngress` closes only internet-wide risky ports | **Proven** | `sg-member`, in the second member account. Before: 22, 5432 and 443 from `0.0.0.0/0`, and 22 from `10.0.0.0/8`. After: 443 from `0.0.0.0/0` and 22 from `10.0.0.0/8` |
| 5 | A `do-not-remediate` tag in a member account blocks the playbook | **Proven** | `s3-denylisted`: `blocked`, `resource_tagged_do_not_remediate`, read through the member guardrails role. That bucket's settings are still false |
| 6 | Approve runs the playbook, in a member account | **Proven** | `role-sessions`: `approval_required`, `decided_by: human (approval link)`, `executed`. The role now carries the `AWSRevokeOlderSessions` deny policy with the run's timestamp |
| 7 | A finding from an account with no roles is logged and left alone | **Proven** | `not-onboarded`: `blocked`, `account_not_onboarded`, all three times it was sent |
| 8 | The per-policy rate limit holds | **Proven** | `rate-1` to `rate-7`, limit 2 per hour: the first two `dry_run`, the next five `blocked`, `rate_limit_exceeded` |
| 9 | Past three times the limit, the circuit breaker trips and pauses every account | **Proven, after a fix** | Second pass of `rate-*`: `circuit_breaker_paused` from the second finding on. While paused, the S3 and security group findings in all three accounts were `blocked` with the same reason |
| 10 | `export_evidence` writes one evidence document per account | **Proven** | Four documents from 36 ledger entries, each with its `sha256`, NIST controls and outcome counts |
| 11 | Teardown removes everything in every account | **Proven** | `terraform destroy`: 133 destroyed. Afterwards the hub had no functions, tables, documents, key aliases or evidence bucket, and no account had a `remediation-orchestrator-*` role |

### What running it for real found

`terraform validate`, tflint, Checkov, ruff and pytest all passed before
each of these surfaced.

| # | Found | By | Fixed |
|---|---|---|---|
| 1 | **No playbook could start.** The `execute_remediation` role allowed `ssm:StartAutomationExecution` on `aws_ssm_document.*.arn`, which for an Automation document is `automation-definition/<name>`. SSM authorizes the call against `document/<name>` and against the `automation-execution/*` it is about to create, so every start was denied. This is in v1.1.0 and affected `auto` and approved remediations alike; Run 1 never reached this step | First `auto` finding: `AccessDeniedException` in the Step Functions history, recorded as `failed` in the ledger | The policy names the `document/` and `automation-definition/` ARNs of the six playbooks, and allows the action on `automation-execution/*`. The member execution role got the same treatment |
| 2 | **The circuit breaker could not trip.** Setting the pause parameter overwrites a SecureString, which needs `kms:Encrypt` on the data key. The role had only `kms:Decrypt` and `kms:GenerateDataKey*`, and the handler logged a warning without the cause, so the breaker stayed off without a trace of why. Also in v1.1.0 | Seven findings past a limit of two left the parameter `false`; CloudTrail showed the denied `kms:Encrypt` | `kms:Encrypt` on the data key for the `check_guardrails` role, and the warning now includes the error |
| 3 | A type error in the new org-mode policy that appears only when member accounts are set, which `terraform validate` does not evaluate | First `terraform plan` | Both branches of the conditional now have the same type |
| 4 | The email subscription to the notifications topic went to `Deleted` within a minute of being created, and again after it was confirmed by hand. A further subscribe request produced no confirmation email. The cause was not established; automated link-following by a mail scanner or browser is the usual one | `list-subscriptions-by-topic` | Not a code change. For this run the approval request was read from an SQS subscription to the same topic. For a real deployment, confirm with `aws sns confirm-subscription --authenticate-on-unsubscribe true`, or subscribe a chat or ticketing integration |

The approval link also had a doubled slash before `decision`. It worked,
and is now built with a single slash.

### What this run does not prove

- **Real Security Hub control findings.** AWS Config is off in this
  organization, so no control produced a finding. The S3.8 and EC2.13
  findings were imported with the generator IDs Security Hub documents;
  the match values in `terraform.tfvars.example` are still unverified
  against a control's real output.
- **Three playbooks.** *Covered by Run 3.* `DisableCompromisedCredentials` and
  `DeactivateStaleAccessKeys` need an IAM user, which this organization's
  SCPs do not allow in member accounts. `IsolateCompromisedInstance` needs
  an instance. All three are covered by unit tests only.
- **Deny and timeout in org mode.** *Covered by Run 3.* Run 1 covers deny in one account.
- **Approval by email.** Run 1 covers it; see finding 4 above.
- **Other regions.** One hub in `us-east-1`. This organization aggregates
  findings from two more regions into it, and a playbook for one of those
  would run in the wrong region; see
  [ORG_MODE.md](ORG_MODE.md#limits).
- **Scale.** Two member accounts, a few dozen findings.
- **GovCloud.** Commercial partition only.
- **Cost.** Not measured; the deployment was up for about an hour.

### Reproduce it

Needs an AWS organization with Security Hub and GuardDuty enabled, a
delegated administrator account, and CLI profiles for it and two member
accounts.

1. `cd examples/org-mode && cp terraform.tfvars.example terraform.tfvars`,
   then set the profiles, account IDs and email address.
2. `terraform init && terraform apply`.
3. `python live_test.py setup --hub <profile> --member-a <profile> --member-b <profile>`
   (add `--outside <profile>` for an account with no roles).
4. Run the `auto` stage, then `approval` and open the Approve link, then
   `breaker`. Findings take one to two minutes to arrive.
5. Reset the circuit breaker, then run `collect`. It writes
   `live-test-evidence.json` with account IDs masked.
6. Run `cleanup`, then `terraform destroy`. Stop any execution still
   waiting for approval first: the state machine is not deleted until its
   executions end.

## Run 1 (2026-09-22): single account, pipeline and approval

Run for real on **2026-09-22** against a real AWS account with Security Hub and
GuardDuty enabled: deployed via `terraform apply`, fed real (GuardDuty-sample)
findings through the real EventBridge -> Step Functions -> Lambda pipeline,
and one finding was carried all the way through a real human clicking a real
approve/deny link in a real email. Verified against AWS's own records
(Step Functions execution history, DynamoDB scans, CloudWatch Logs) rather
than only the tool's own output. The account ID is masked below and in the
evidence files.

The point isn't that it worked first time - it didn't, four times over (see
section 2). The point is that each claim below has evidence a reader can
check and a way to reproduce it.

## What was tested

| | |
|---|---|
| **Account** | One AWS account, real Security Hub + GuardDuty enabled for the run, disabled again afterward |
| **Deploy** | `terraform apply` from `terraform/`, `policy_registry_seed` = the three items in `terraform.tfvars.example` verbatim, `enable_lambda_reserved_concurrency = false` (this account's Lambda concurrency limit is 10 - see bug #2) |
| **Findings** | `aws guardduty create-sample-findings` - real synthetic findings through the real GuardDuty -> Security Hub integration, not fabricated EventBridge input |
| **Approval** | A real SNS email subscription (confirmed by the person running this), a real click on the emailed deny link |

## 1. Claims and evidence

| # | Claim | Result | Evidence |
|---|---|---|---|
| 1 | A Security Hub finding flows EventBridge -> Step Functions -> normalize -> lookup_policy -> check_guardrails -> record_ledger | **Proven** | [`pipeline-executions.json`](proof/pipeline-executions.json), executions 1-2: two real GuardDuty sample findings, two `SUCCEEDED` executions, two ledger entries with `mode: dry_run` |
| 2 | The `default` policy is a true fallback - an unmatched finding is logged, not silently dropped | **Proven** | Same file: both findings' real ASFF `Types` didn't match any specific rule and fell through to `default`/`dry_run` |
| 3 | The registry's own documented caveat ("match values aren't guaranteed ASFF strings without checking a live finding") is true, not just a hedge | **Proven** | Same file: `terraform.tfvars.example`'s `guardduty-compromised-credentials` rule (`Unusual Behaviors/User`) never matched either real GuardDuty finding's actual `Types` |
| 4 | The break-glass DynamoDB edit path documented in `POLICY_REGISTRY.md` works, and a plain `terraform apply` reverts it | **Proven** | A `match_value` edited directly in the table took effect on the next finding; the next `terraform apply` (deploying the bug #4 fix) silently reverted it back to the tfvars value, exactly as an unmanaged drift would |
| 5 | `approval_required` pauses the state machine on a real task token and sends a real signed link | **Proven** | [`pipeline-executions.json`](proof/pipeline-executions.json), execution 3: state machine `RUNNING`, `pending-approvals` item with `consumed: false` and a real task token, real SNS email received |
| 6 | Clicking deny resolves the task token, denies the execution, and records who decided | **Proven, after a fix** | Same file: `SUCCEEDED`, `outcome: denied`, `decided_by: "human (approval link)"`, `pending-approvals` item now `consumed: true` |
| 7 | The seeded policy registry's `severity_threshold: null` case stores correctly as a native DynamoDB NULL | **Proven, after a fix** | [`policy-registry-item.json`](proof/policy-registry-item.json) |
| 8 | Teardown removes everything, including the KMS-encrypted evidence bucket | **Proven** | `terraform destroy`: 87 destroyed, 0 remaining; `aws lambda list-functions` / `list-tables` / `s3api head-bucket` all empty/404 afterward |

## 2. What running it for real found

None of these were caught by `terraform validate`, `tflint`, Checkov, ruff,
or pytest - all passed before every one of them surfaced. Three broke the
deploy outright; the fourth broke the module's core safety feature
(a human being able to stop an automated action) silently, returning a
generic-looking failure with no indication the click had no effect.

| # | Found | By | Fixed |
|---|---|---|---|
| 1 | `dynamodb.tf`'s `severity_threshold = cond ? {NULL=true} : {S=str}` unifies the two branches' object types; HCL coerces the bool to the string `"true"`, and DynamoDB then rejects it: `unexpected raw attribute type (string) for data type descriptor: NULL` | First `terraform plan` | Routed both branches through `jsonencode`/`jsondecode` so the ternary only ever unifies plain strings; see `dynamodb.tf` |
| 2 | All 8 Lambdas' hardcoded `reserved_concurrent_executions` (summing to 131) assume an account with the standard 1,000-execution concurrency quota. This account's real limit is 10 - a fresh account default, not unusual - so `PutFunctionConcurrency` failed on every function: *"decreases account's UnreservedConcurrentExecution below its minimum value of [10]"* | First `terraform apply` | New `var.enable_lambda_reserved_concurrency` (default `true`, preserves existing behavior); set `false` to deploy unreserved. See `variables.tf` and every `lambda-*.tf` |
| 3 | The shared KMS key's policy only grants CloudWatch Logs access for `/aws/lambda/<prefix>-*` log groups. The Step Functions state machine's log group (`/aws/vendedlogs/states/<prefix>`) and the API Gateway access-log group (`/aws/apigateway/<prefix>-*`) reuse the *same key* but don't match that pattern, so `CreateLogGroup` failed for both: *"The specified KMS key does not exist or is not allowed to be used"* | Second and third `terraform apply` (one failure each, sequentially) | Added both log-group ARN patterns to the key's `ArnLike` condition. See `lambda-common.tf` |
| 4 | **The approval callback never worked.** `consumed` is a DynamoDB reserved keyword; referencing it bare in `UpdateExpression`/`ConditionExpression` fails at parse time with `ValidationException`, not the `ConditionalCheckFailedException` the code's `except` clause was written to catch - so every approve/deny click, ever, silently failed while the API still returned nothing indicating success or failure to the Lambda's own caller (API Gateway logged the 500; the emailed link gave no visible error). The rest of the codebase (`guardrails.py`) already used `ExpressionAttributeNames` for its own reserved words (`count`, `ttl`) - this was an isolated miss in one file | Clicking a real deny link end to end, then reading the Lambda's CloudWatch Logs | Added `ExpressionAttributeNames` and referenced `#consumed` in both expressions. See `terraform/lambda/approval_callback/handler.py` |

## 3. What this does not prove

- **The `auto` mode (`s3-public-access`).** *Covered by Run 2.* Its match value (`Software and Configuration Checks/S3`) comes from Security Hub's own control checks, not GuardDuty, and there's no on-demand equivalent of `create-sample-findings` for those - forcing one needs either a real non-compliant resource and a wait for Security Hub's periodic re-scan, or `BatchImportFindings` against a synthetic ASFF document. Neither was done here. The `execute_remediation` Lambda's actual invocation of an SSM Automation document is thus unexercised in this run.
- **`approve`, not just `deny`.** *Covered by Run 2.* The deny path resolves the same task token and runs the same ledger-recording code as approve; it does not exercise `execute_remediation` actually starting the `DisableCompromisedCredentials` SSM document.
- **Guardrails under load.** *Covered by Run 2.* `max_actions_per_hour` and the circuit breaker (`/remediation-orchestrator/paused`) were never exercised - only one finding per policy ran, well under any rate limit.
- **`export_evidence`.** *Covered by Run 2.* The scheduled evidence exporter (`rate(1 day)`) was not manually invoked or verified against the ledger entries this run produced.
- **Multi-account / GovCloud.** Tested in one commercial-partition account only. *Run 2 covers multi-account.*
- **The approval link's known limitation (pre-2.0 flow).** At the time, `approval_callback/handler.py`'s docstring noted the HMAC signature proves the link wasn't tampered with, not who clicked it - anyone with the email can decide. Not attacked or re-verified here.
- **Cost.** Real Lambda/Step Functions/DynamoDB/KMS/Secrets Manager charges accrued for roughly the hour this was live; not measured.

## 4. Reproduce it

Prerequisites: an AWS account with Security Hub and GuardDuty enabled (or
enable them as part of this - `aws guardduty create-detector --enable` /
`aws securityhub enable-security-hub`); an email address you can confirm an
SNS subscription from.

1. `cd terraform && cp terraform.tfvars.example terraform.tfvars`, set `notification_email`. If your account's Lambda concurrency limit is under ~150 (`aws lambda get-account-settings`), also add `enable_lambda_reserved_concurrency = false`.
2. `terraform init && terraform apply`.
3. Confirm the SNS subscription email.
4. `aws guardduty create-sample-findings --detector-id <id> --finding-types "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS" "Policy:IAMUser/RootCredentialUsage"` - wait ~1-2 minutes for Security Hub to ingest them from GuardDuty.
5. `aws stepfunctions list-executions --state-machine-arn <arn>` - expect two `SUCCEEDED` executions; `aws dynamodb scan --table-name <prefix>-remediation-ledger` to see both landed on `default`/`dry_run`.
6. To exercise `approval_required` with a value that will actually match: read the real finding's `Types` from the ledger or `aws securityhub get-findings`, then `aws dynamodb update-item` the `guardduty-compromised-credentials` policy's `match_value` to that prefix (see `POLICY_REGISTRY.md`'s break-glass note), and generate a fresh sample finding of the same type.
7. Confirm the execution is `RUNNING`, find the approval email, click deny (or approve, if you're prepared for `DisableCompromisedCredentials` to actually run against the sample finding's principal).
8. Re-check the execution (`SUCCEEDED`) and the ledger (`outcome: denied` or the remediation's own outcome).
9. Set `evidence_bucket_force_destroy = true` in tfvars, run `terraform apply`, then `terraform destroy` (or empty both the evidence and access-logs buckets first, including all object versions and delete markers; late access logs can refill the second one, so empty it again if the destroy stops), then disable GuardDuty/Security Hub if you enabled them only for this.

`docs/proof/pipeline-executions.json` and `policy-registry-item.json` hold the machine-readable evidence from this run.
