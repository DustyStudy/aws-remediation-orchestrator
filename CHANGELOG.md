# Changelog

All notable changes to this repo are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `scripts/wiz-response-action/send_to_orchestrator.py`: a custom response
  action for Wiz Remediation and Response (Outpost Lite). It imports one
  finding (`generator_id` `wiz/action/handoff`) into Security Hub in the
  account that owns the resource, so the orchestrator applies its policy,
  guardrails, approval, playbook and ledger. Supports S3 buckets, EC2
  security groups, EC2 instances and IAM users in the orchestrator's region.
  Not yet run in a real Wiz tenant. See its README and the example in
  `docs/POLICY_REGISTRY.md`.
- `examples/org-mode/live_test_wiz_action.py`: a live test that runs the
  response action against an org-mode deployment with a stand-in for the
  `wiz` package, as a role holding only `securityhub:BatchImportFindings`,
  and checks the ledger and the resources. Not yet run. It does not show
  what a real Wiz tenant passes.

### Documentation
- The README is rewritten and shorter, and its quick start now sets every
  policy to `dry_run`. The playbook table moved to `docs/PLAYBOOKS.md`, the
  component table and repository layout to `docs/ARCHITECTURE.md`, and the
  test commands to `docs/OPERATIONS.md`.

## [2.3.0] - 2026-12-23

Adds org-wide Windows patching, lets the Wiz bridge name real resources, and
is the first version run live in AWS GovCloud.

Upgrade notes: in org mode, apply `modules/playbook-roles` in each member
account before the hub. If you use the Wiz bridge from the root module, set
`wiz_finding_bridge`; without it no playbook can act on a Wiz finding. See
`docs/OPERATIONS.md` "Upgrade to 2.3.0".

### Documentation
- Live run 11: AWS GovCloud. Live run 12: the Wiz bridge and patch now, which
  `examples/org-mode/live_test_intake.py` reproduces. The example takes
  `enable_wiz_finding_bridge`, `wiz_finding_bridge` and
  `patch_now_github_repository`.
- Live run 10 (`docs/PROOF.md`): a narrowly scoped approver, the F32-F34
  fixes, the principal tag, region and account blocks, timeout records for a
  seven-finding batch, and cost. `examples/org-mode/live_test_gaps.py`
  reproduces it; the example takes `external_ssm_document_arns` and outputs
  `policy_table` and `approval_invoke_arn`.
- Security Hub sends one finding per event, so the docs no longer describe a
  batch delivered by Security Hub as an open test.

### Security
- `patch_now_github_repository` creates the patch-now OIDC role, trusted only
  for the repository's `patch-now` environment subject (`aud`
  `sts.amazonaws.com`). OPERATIONS.md lists the environment settings it
  relies on: required reviewer, prevent self-review, `main` only.
- Playbook automation role trust adds `aws:SourceAccount` and
  `aws:SourceArn` (`automation-execution/*` in the same account).
- patch-now sets `AWS_USE_FIPS_ENDPOINT=true` for an `aws-us-gov` role.
- CI installs Terraform 1.17.2 instead of the newest release at run time
  (`terraform_version` in `lint-and-scan.yml`), after an unconfirmed
  [report](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk)
  that HashiCorp release-signing keys were exposed. Dependabot does not
  bump this input; raise it by hand (SR-3, SR-4, SR-11, CM-2, CM-3, SI-7).
- `terraform/.terraform.lock.hcl` is committed: CI resolves aws 6.75.0,
  archive 2.8.1 and random 3.9.1 (all released before 2026-12-05) with
  hashes for four platforms, and TFLint is pinned to v0.66.0.

### Added
- `scripts/check.sh` runs the fast checks that define done (compileall,
  ruff, pytest, `terraform fmt`, `init`, `validate` and `test`), quiet on
  success. The required `Python (pytest, ruff, compileall)` and
  `Terraform (fmt, validate, tflint, Checkov)` jobs now call
  `check.sh python` and `check.sh terraform`; TFLint and Checkov stay in CI.
- A Claude Code Stop hook (`.claude/hooks/on-stop.sh`) runs
  `scripts/check.sh` in cloud sessions and sends failures back to Claude,
  giving up after 3 tries. `.claude/settings.json` denies Claude's Edit
  tool on the hook, the settings and `scripts/check.sh`; that is a
  guardrail only (a shell command can still write them), and the required
  CI jobs are the gate.
- `.github/CODEOWNERS` for the risky paths and `REVIEW.md` for Claude Code
  Review.
- `PatchWindowsInstance` playbook: checks the node is SSM-managed, online
  and Windows, then installs the given KBs (`AWS-InstallWindowsUpdates`) or
  runs the patch baseline (`AWS-RunPatchBaseline`). Own least-privilege role
  `<prefix>-patch-automation-role`, shared to member accounts like the
  other playbooks.
- "Patch now": `.github/workflows/patch-now.yml` (manual, OIDC, `patch-now`
  environment, dry run by default) runs `scripts/patch_now.py`, which starts
  rate-controlled runs of the playbook on every Windows node in the hub and
  member accounts, checks the circuit breaker and the `do-not-remediate` tag
  before every start, and writes ledger items
  (`generator_id` `patch_now`).
- `scripts/patch_now.py` lists, per account and region, Windows EC2
  instances SSM does not manage (so not patched), with a total and a
  `GITHUB_STEP_SUMMARY` table, on every run including dry runs. Exit code
  unchanged.
- Example policy `inspector-iis-cve-2026-105519` for the actively exploited
  IIS RCE CVE-2026-105519.
- `modules/wiz-finding-bridge`: optional `vulnerability_id_field_path`,
  `resource_region_field_path` and `resource_account_field_path` (default
  `null`, off). A resolved CVE becomes `Vulnerabilities[0].Id`, so a
  `vulnerability_id` policy can match Wiz findings; see the
  `wiz-iis-cve-2026-105519` example in `docs/POLICY_REGISTRY.md`. Values are
  checked against strict patterns first.
- OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`, weekly and
  on push to `main`, results published to api.scorecard.dev only) and a
  Scorecard badge in the README.

### Fixed
- `patch_now_github_repository` takes optional `owner_id` and `repository_id`.
  Without them the patch-now role refused every repository created after
  July 15, 2026, whose OIDC subject carries both IDs.
- A hub with `patch_now_github_repository` and its members can be created in
  one apply, as `examples/org-mode` does; the plan failed on `for_each`.
- `enable_wiz_finding_bridge = true` gave no way to set the bridge's field
  paths, so every Wiz finding arrived with a placeholder resource that no
  playbook could act on. The new `wiz_finding_bridge` variable passes them on.
- The Wiz bridge function follows `enable_lambda_reserved_concurrency = false`.
  It always reserved 5, which fails in an account with a low Lambda limit.

### Changed
- `modules/playbook-roles`: with `hub.patch_now_role_arn` set, creates
  `<prefix>-member-patch-now-role`, trusted only by that role, which can
  start only `PatchWindowsInstance` as only the patch role. The member
  execution role may also pass the patch role. Apply the module in each
  member account before the hub. New root variable `patch_now_role_arn`.
- `execute_remediation` records a `PatchWindowsInstance` run still going at
  its poll deadline as `executed` (status says still running), not `failed`.
- `modules/wiz-finding-bridge`: new `ec2_target_account_ids` (default `[]`).
  When the value at `resource_id_field_path` is an EC2 instance ARN (or a
  bare instance id with the new region and account paths) in the bridge's
  region and a listed account, the imported resource is `AwsEc2Instance`
  instead of `Other`. With the default, nothing changes.
- `asff.normalize` raises `MalformedFindingError` for a missing or
  non-string `Resources[0].Id` instead of a `KeyError`/`AttributeError`.
- `lookup_policy` runs an `auto` policy as `approval_required` for a
  rerouted Wiz finding (`rerouted_from_account_id` set); the ledger records
  `rerouted_from_account_id` and `mode_forced_by`.
- `asff.normalize` routes a Wiz bridge finding to the instance's account
  instead of `AwsAccountId`, which a default-product import must set to the
  importer. It does so only when `AwsAccountId` and the default product are
  both the hub's own account (`normalize_finding` and `record_timeout` pass
  it from their function ARN), the generator is `wiz/`, and the resource is
  `AwsEc2Instance` with a strict instance ARN in the finding's partition and
  region. A member account's own import cannot target another member.
  Accounts not onboarded are still blocked. Anyone allowed
  `BatchImportFindings` in the hub, or holding the webhook URL, can request
  remediation of an instance in a listed account. A request for another
  account always needs approval; one for an instance in the hub's own
  account (if the hub is listed) follows the policy's mode, so keep Wiz
  policies `approval_required`. A workflow timeout's ledger row keeps
  `rerouted_from_account_id` but not `mode_forced_by`.

### Maintenance
- GitHub Actions: harden-runner 2.24.0, codeql-action 4.39.7,
  checkov-action 12.3151.0. Dev: ruff 0.17.7, boto3 1.45.0.

## [2.2.0] - 2026-12-05

Upgrade notes: drain executions waiting for approval before applying (an
approval requested by the old definition is blocked as
`approval_not_verified`); apply `modules/playbook-roles` in each member
account before the hub; merge any evidence bucket policy added outside
Terraform; point evidence consumers at the new `periods/` prefix. See
`docs/OPERATIONS.md` "Upgrade to 2.2.0".

### Security
- A bare resource name on a finding routed to the S3 playbook is checked
  for `do-not-remediate` as a bucket, whatever its resource type. Wiz
  findings (type `Other`) skipped the check.
- The S3 playbook gets `AccountId` (`ExpectedBucketOwner`) whenever the
  policy names this deployment's own S3 document, by name or by ARN, and
  never for another document that only shares its suffix.
- The stale-key playbook refuses an ARN with an empty partition.
- Policy matching and the severity floor read the provider-owned
  `FindingProviderFields.Types` and `Severity.Label`. Before, anyone with
  `securityhub:BatchUpdateFindings` could retype or re-rate a genuine AWS
  finding (its `ProductArn` unchanged) to match a product-bound rule, such
  as the `auto` S3 rule or the instance isolation rule.
- After a human approval, the guardrail recheck verifies the decision
  against the pending-approvals item the IAM-authenticated callback
  reserved, bound to this execution, finding and policy. A task output
  sent with a leaked task token is blocked as `approval_not_verified`.
  State machine logs no longer include execution data (they contained
  task tokens).
- `do-not-remediate` is also checked on the IAM user or role a credential
  playbook changes or that a finding names as its resource (Security Hub
  IAM.3/IAM.22), reading IAM's own tags with pagination
  (`principal_tagged_do_not_remediate`). Before, a GuardDuty access-key
  finding skipped the tag check entirely, and the Resource Groups Tagging
  API never returned IAM tags. An S3 finding naming its bucket without an
  ARN is now checked too.
- Outside org mode, findings from other accounts are blocked
  (`account_not_onboarded`); in any mode, findings aggregated from other
  regions are blocked (`region_not_served`). Before, either could change a
  same-named resource in the deployment's own account or act on S3/IAM
  across regions.
- `DeactivateStaleAccessKeys` accepts only an IAM user ARN in its own
  account, and this deployment's `S3PublicAccessRemediation` passes the
  finding's account as `ExpectedBucketOwner` (new optional `AccountId`
  parameter).
- `external_ssm_document_arns` must be full SSM document ARNs (Amazon-owned
  documents included), with no wildcards. The docs state that external documents run with the hub's
  privileges and only for hub-account findings.
- Both S3 buckets deny requests without TLS.
- The Wiz bridge topic uses the module's own KMS key instead of
  `aws/sns`; that key has a 30-day deletion window and a Logs grant scoped
  to the module's log groups.
- In org mode, the notifications topic and data key allow the six exact
  member playbook role names instead of a role-name pattern.
- The Step Functions and EventBridge role trust policies require
  `aws:SourceAccount`. The approvals API access log records the caller's
  IAM ARN. A redundant `kms:*` grant on `Resource = "*"` was removed from
  the evidence exporter.
- `scripts/decide.py` no longer prints the approval API's response body
  (#61).

### Fixed
- The rate limit and circuit-breaker auto-trip count only `auto` and
  `approval_required` findings. Before, 30 findings an hour falling to the
  default `dry_run` policy paused every remediation org-wide.
- `record_timeout` no longer counts another execution's ledger item for
  the same finding as this execution's, which left timed-out findings out
  of the ledger. Ledger items carry `workflow_execution_arn`.
- Notification subjects drop characters SNS rejects, so a finding title
  with a line break can no longer fail the whole batch.
- The evidence export covers fixed, closed UTC periods of
  `evidence_lookback_hours`, and re-exports the previous period. Before, a
  rolling window missed rows written late or near the run time, and
  sub-daily schedules overwrote each other.
- Every SSM Automation terminal status is recognised
  (`CompletedWithSuccess` is a success, `ChangeCalendarOverrideRejected` a
  failure), and a playbook still running at the poll deadline is recorded
  as such.
- `record_timeout` reads the ledger with strong consistency.
- A retried `ExecuteRemediation` invocation can't start a playbook twice
  (idempotent `ClientToken`).
- A non-ASCII approval signature returns 403 instead of 500.
- `pip install --require-hashes -r requirements-dev.txt` works on Windows
  again (the lock had lost pytest's `colorama` dependency).

### Changed
- Evidence reports are written to
  `remediation-orchestrator/periods/<period start>/<account>-<region>.json`.
  Reports from earlier versions stay where they were and are never
  overwritten. A consumer reading the old run-date folders must switch to
  the new prefix.
- Validation: `name_prefix` (lowercase letters, digits, hyphens, at most
  32 characters, the limit for the derived IAM role names), plan fails
  when the access-logs bucket name would exceed 63 characters in the
  region, policy registry `mode` values, and `evidence_lookback_hours`
  (must divide 24 or be a multiple of it; it is now the period length).
- The module manages the evidence bucket's policy (TLS deny). A policy
  added outside Terraform is replaced; merge its statements first.

### Documentation
- SECURITY.md lists supported versions; EVIDENCE_SCHEMA, POLICY_REGISTRY,
  ORG_MODE, ARCHITECTURE, OPERATIONS and the README were corrected against
  the code.

### Maintenance
- GitHub Actions: harden-runner 2.23.0, codeql-action 4.39.5,
  checkov-action 12.3146.0. Dev: ruff 0.17.6, boto3 1.44.10.

## [2.1.1] - 2026-11-24

### Fixed
- A timed-out execution no longer leaves its findings out of the audit
  ledger. Step Functions stops a timed-out execution without running a
  catch state, so a finding still waiting (usually for approval) had no
  ledger item; live run 8 showed this. A new `record_timeout` function,
  invoked by EventBridge when an execution times out, writes a `timed_out`
  item for each finding of the execution that has no item from the
  execution's lifetime. The write is conditional, so a redelivered event
  writes nothing twice, and a failed recording goes to the notifications
  topic. The evidence export counts `timed_out` items and marks the period
  `fail`, like `failed` ones.

### Documentation
- Live run 8 evidence: the 2.1.0 execution time limit stops an execution
  waiting for approval, and the `ExecutionsTimedOut` alarm notifies
  (`docs/PROOF.md`, `docs/proof/run-8.json`).

## [2.1.0] - 2026-11-24

### Added
- `execution_timeout_seconds`: an overall time limit for each workflow
  execution (see below).

### Fixed
- The `ExecutionsTimedOut` alarm can fire. The state machine had no overall
  time limit, so no execution could ever time out. Executions now stop after
  `execution_timeout_seconds` (new variable; default
  `approval_timeout_seconds` plus two hours), which covers one approval wait
  and every step's throttling retries. A stuck execution now surfaces as an
  alarm instead of running until Step Functions' one-year limit.

## [2.0.1] - 2026-11-24

### Fixed
- A burst of findings no longer drops most of them when the account's Lambda
  concurrency quota is low. In live run 6, about 3,000 Amazon Inspector
  findings on one instance arrived within minutes; with a quota of 10, about
  1,700 executions failed after three quick throttling retries. Every Lambda
  task, including the approval request, now retries
  `Lambda.TooManyRequestsException` up to 12 times with exponential backoff
  capped at 60 seconds and full jitter. A throttled invocation never ran, so
  the retry cannot repeat an action.
- Approval messages state the configured `approval_timeout_seconds` instead
  of always saying "24 hours".

### Maintenance
- Live run 6 on 2.0.0: Amazon Inspector CVE routing isolated a real
  instance, and the aborted and failed workflow alarms were delivered through
  the encrypted topic (`docs/proof/run-6.json`).

## [2.0.0] - 2026-11-24

### Fixed
- Normalize every finding in a batch and retain auditable rejected records.
- Record policy, guardrail and approval-request failures; retry ledger writes
  with a stable timestamp and alarm independently on workflow failures.
- Reserve an immutable approval decision before delivery; retry the same
  decision after transient callback errors without reopening opposing choices.

### Security
- An approved remediation now re-checks the circuit breaker and the
  `do-not-remediate` tag before it runs. Before, a breaker set or a tag
  added while the approval waited (up to `approval_timeout_seconds`) did
  not stop the action once someone approved it. The recheck does not count
  against the rate limit again. A blocked approval is recorded as `blocked`
  with the approver as `decided_by`; a recheck error is recorded as `failed`.
- `approval_timeout_seconds` is validated to 60-86400 seconds. A longer
  wait outlived the 24-hour approval link and could only end in a timeout.
- Policy items take an optional `product` (`aws/guardduty`,
  `aws/inspector`, `aws/securityhub`) that must match the product in the
  finding's `ProductArn`. A finding imported with `BatchImportFindings` gets
  `<account>/default`, so it can no longer match a rule meant for GuardDuty.
  `terraform.tfvars.example` sets it on every acting rule. Existing items
  without it match as before.
- Approval emails name the finding's `ProductArn` and `GeneratorId`, so an
  approver can tell a finding imported with `BatchImportFindings` from one
  GuardDuty or Inspector raised.
- Document adding port 3000 to `open_ingress_revoke_ports` where Flowise
  runs, after attackers exploited internet-facing Flowise servers
  (CVE-2025-59528, CVE-2026-41264; The Hacker News, 2026). The default
  stays the same because Grafana, Gitea and Gotenberg also use port 3000.
- Route Amazon Inspector findings by CVE: the policy registry gains a
  `vulnerability_id` match field (exact match on the finding's
  `Vulnerabilities[].Id`) and an optional `resource_type` filter.
  `terraform.tfvars.example` seeds approval-required
  `IsolateCompromisedInstance` rules for EC2 instances with php2shell,
  unauthenticated remote code execution in PHP
  ([CVE-2026-109618 and CVE-2026-109619](https://www.tenable.com/blog/php2shell-cve-2026-109618-cve-2026-109619-frequently-asked-questions-about-critical-php-remote)).
  NIST SP 800-53 Rev5: SI-2, IR-4, SC-7.
- `DisableCompromisedCredentials` also deactivates the user's active
  service-specific credentials (Bedrock API keys, CodeCommit Git
  credentials, Keyspaces passwords), which LLMjacking actors add as a
  second way in
  ([FortiGuard Labs, 2026-09-03](https://www.fortinet.com/blog/threat-research/someone-else-is-using-your-ai)).
  The credentials automation role gains
  `iam:ListServiceSpecificCredentials` and
  `iam:UpdateServiceSpecificCredential` on `user/*`. NIST SP 800-53 Rev5:
  IR-4, AC-2(3), IA-5.
- **Breaking approval change:** GET links are read-only; submissions require
  IAM-authenticated POST. Record the IAM actor on both approval and denial.
  Drain existing executions before upgrading; see `docs/OPERATIONS.md`.

### Maintenance
- Share eight identical Lambda trust policies without moving resources.
- Add Python regressions and mocked Terraform workflow tests.
- Live run 5: the guardrail recheck after approval, the `product` filter
  and Bedrock API key deactivation, on the release candidate
  (`docs/proof/run-5.json`).
- Live run of the approval flow, delivery recovery and a batch
  (`docs/CASE-STUDY.md`, run 4 in `docs/PROOF.md`).
- `live_test_playbooks.py deny` submits an IAM-signed POST.


### Changed
- `open_ingress_revoke_ports` now includes 4000 (LiteLLM proxy) and 11434
  (Ollama) by default, so `RevokeOpenSshRdpIngress` closes self-hosted AI
  servers opened to `0.0.0.0/0` or `::/0`. Remove them from the variable
  to keep the old behavior.
- `terraform.tfvars.example` routes Security Hub control EC2.18
  (unrestricted ingress on unauthorized ports) to the same playbook.
  EC2.19 does not report these two ports.

## [1.2.0] - 2026-10-06

### Added
- Third live run (`examples/org-mode/live_test_playbooks.py`):
  `DisableCompromisedCredentials`, `DeactivateStaleAccessKeys` and
  `IsolateCompromisedInstance` run in member accounts against real IAM
  users and a running instance, plus a denied and a timed-out approval in
  org mode. Every claim held; no code change was needed
  (`docs/PROOF.md`). The org-mode example now passes
  `approval_timeout_seconds`, `stale_key_max_age_days` and
  `stale_key_exempt_tag_key` through to the module.
- Org mode. Set `org_member_account_ids` on a deployment in the Security
  Hub delegated administrator account and a playbook for a member
  account's finding runs in that account: `execute_remediation` assumes a
  role there and starts the hub's shared document as the member's own
  playbook role. The `do-not-remediate` tag is read in the member account
  too. A finding from an account that isn't listed is recorded as
  `blocked` with the reason `account_not_onboarded`. See
  `docs/ORG_MODE.md` and `examples/org-mode`.
- `modules/playbook-roles`: the six playbook roles, plus the two roles the
  hub assumes when it is applied in a member account.
- `member_account_config` output with the inputs that module needs.

### Fixed
- No playbook could start: the `execute_remediation` role allowed
  `ssm:StartAutomationExecution` on `automation-definition/<name>` ARNs,
  but SSM authorizes the call against `document/<name>` and
  `automation-execution/*`. Both `auto` and approved remediations were
  denied. Found by the org-mode live run (`docs/PROOF.md`).
- The circuit breaker could not trip: overwriting the SecureString pause
  parameter needs `kms:Encrypt` on the data key, which the
  `check_guardrails` role lacked. The warning it logged now includes the
  error.
- The approval link no longer has a doubled slash before `decision`.

### Changed
- The playbook roles moved from the root module into
  `modules/playbook-roles`. `moved` blocks carry existing state across, so
  an upgrade plans no changes to them.
- The notifications topic and the evidence bucket are now encrypted with
  the module's data CMK instead of the AWS-managed `aws/sns` and `aws/s3`
  keys. The SSM automation roles that publish to the topic get
  `kms:GenerateDataKey*`/`kms:Decrypt` on that key. Objects already in the
  evidence bucket keep their old key until rewritten.
- The data key now sets `deletion_window_in_days = 30` explicitly.
- Trivy inline ignores for the access-log bucket (SSE-S3 is required for
  log delivery) and the rate-limit table (no PITR), matching the existing
  checkov skips.

## [1.1.0] - 2026-09-30

### Changed
- `RevokeOpenSshRdpIngress` now also closes internet-wide database and
  cache ports. A new `RiskyPorts` document parameter takes its default
  from the `open_ingress_revoke_ports` variable: 22, 3389, 1433, 1521,
  3306, 5432, 6379, 9200 and 27017. Set the variable to `[22, 3389]` to
  keep the old behavior. The document name is unchanged, so existing
  policy items keep working.
- `terraform.tfvars.example` routes Security Hub control EC2.19
  (high-risk ports) to the same playbook.
- CI: every workflow is audited by zizmor, every Linux job starts with
  harden-runner in audit mode, and Dependabot waits 7 days before
  proposing an update.

### Added
- `RevokeRoleSessions` playbook: denies every session of the IAM role in a
  GuardDuty credential finding that was issued before now, using the same
  `AWSRevokeOlderSessions` policy as the IAM console. It refuses to act on
  a role in another account, on Identity Center roles, on service-linked
  roles and on the orchestrator's own roles. `DisableCompromisedCredentials`
  only covers IAM user keys, so stolen role credentials had no playbook.
- Normalized findings carry `principal_role_name`, read from the ASFF
  `AwsIamAccessKey` resource, for playbooks that act on a role.
- Three playbooks, ported from aws-cloud-security-toolbox so the
  orchestrator no longer depends on another repo's documents:
  - `RevokeOpenSshRdpIngress`: revokes internet-wide 22/3389 ingress.
  - `IsolateCompromisedInstance`: snapshots volumes, then moves every
    network interface to a per-VPC isolation group it creates on first use.
  - `DeactivateStaleAccessKeys`: deactivates only a user's stale keys
    (defaults match Security Hub IAM.3 and IAM.22).
- `modules/wiz-finding-bridge`, off by default: imports Wiz webhook
  deliveries into Security Hub as ASFF findings with a `wiz/` generator id.
- `playbook_document_names` output, and seed examples for the new
  playbooks in `terraform.tfvars.example`.
- Unit tests for every playbook script and the Wiz bridge.

### Fixed
- `DisableCompromisedCredentials` took the user name from the finding's
  first resource ID. In Security Hub's copy of a GuardDuty finding that's
  the access key ID or an EC2 instance, so the playbook could never find
  the user. It now gets the user from the `AwsIamAccessKey` resource
  (`principal_user_name`), refuses findings about a role, and refuses a
  finding from another account.
- The `guardduty-compromised-credentials` seed matched
  `Unusual Behaviors/User`, which no GuardDuty finding uses. It now
  matches `TTPs/UnauthorizedAccess:IAMUser-MaliciousIPCaller`.
- The `do-not-remediate` tag check called the tagging API with any
  resource id. A third-party finding whose resource id isn't an ARN made
  that call fail. Non-ARN ids now skip the check.

## [1.0.0] - 2026-09-29

First tagged release.

### Added
- Security Hub finding pipeline: EventBridge to Step Functions (normalize,
  policy lookup, guardrails, route by mode) with Lambda and SSM Automation.
- Policy registry in DynamoDB with `auto`, `approval_required`, `dry_run`
  and `ignore` modes, seeded from Terraform.
- Guardrails: per-policy hourly rate limit and a circuit breaker.
- Human approval gate: HMAC-signed approve/deny links sent through SNS.
- Audit ledger with a scheduled compliance-evidence export to a
  KMS-encrypted S3 bucket.
- Dispatch to externally owned SSM documents through
  `external_ssm_document_arns`.
- `enable_lambda_reserved_concurrency` for accounts with a low Lambda
  concurrency quota.
- CI: ruff, pytest, tflint, Checkov, Trivy and Gitleaks.
- `docs/PROOF.md`: end-to-end run against a real AWS account.

### Fixed
Found during the real-account run in `docs/PROOF.md`:
- Approval callback failed on every click because `consumed` is a DynamoDB
  reserved word. It now uses `ExpressionAttributeNames`.
- A null `severity_threshold` was stored as the string `"true"` instead of
  a DynamoDB NULL.
- The KMS key policy did not allow the Step Functions and API Gateway log
  groups, so their creation failed.

[Unreleased]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v2.3.0...HEAD
[2.3.0]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v1.2.0...v2.0.0
[1.2.0]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/DustyStudy/aws-remediation-orchestrator/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/DustyStudy/aws-remediation-orchestrator/releases/tag/v1.0.0
