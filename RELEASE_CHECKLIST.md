# Release checklist: 2.2.0

Release branch: `release/2.2.0` (PR #64, merged to `main` as `96567cc` on 2026-12-05), cut from `main` at `227f1b1`
(v2.1.1 plus #61, #62). Release candidate commit: see "Final verification".
Updated 2026-12-05. **Released:** tag `v2.2.0` on `a909822` (PR #68's merge), 2026-12-05. The 2.0.0 checklist this file replaces is in git history at `c0af45f`.

There is no roadmap, milestone or open issue. Scope: every change since v2.1.1,
the open Dependabot updates, and the bugs and vulnerabilities found by the
release reviews below. Supported environments (from README and docs):
Terraform >= 1.5 (>= 1.7 for `terraform test`), Python 3.12 Lambda runtime,
AWS commercial and GovCloud partitions, single-account and org mode.

Status: `PASS`, `FAIL`, `OPEN` (not yet run), `BLOCKED` (needs owner action).

## Criteria

| ID | Check | Expected outcome | Status | Evidence / blocker |
|---|---|---|---|---|
| R1 | compileall, ruff, pytest | All pass | PASS | Fresh clone of `d5608ff`: compileall OK, ruff clean, 278 passed |
| R2 | `terraform fmt -check`, `init -backend=false`, `validate`, `test`; `examples/org-mode` validate | All pass | PASS | Fresh clone of `d5608ff`: fmt OK, valid, 21 test runs passed, org-mode valid |
| R3 | CI on PR #64: Python, Terraform (fmt/validate/test/tflint/Checkov), CodeQL, Gitleaks, Trivy, zizmor | All green | PASS | PR #64 head `6bcb613` all green; `main` at `96567cc`: Lint and Security Scan, Security Scan, CodeQL green |
| R4 | `pip install --require-hashes -r requirements-dev.txt` on Linux (CI) and Windows | Installs | PASS (Windows) | Fresh Windows install of `d5608ff`; Linux is the CI Python job (R3) |
| R5 | Dependabot #54 (pip) and #63 (actions) integrated | On the branch, checks green | PASS | Merged (`06f8526`, `125bd9f`); local suites green; CI in R3. Close #54/#63 when #64 merges |
| R6 | Security review of Lambda, playbook and CLI Python | No open critical/high in scope | PASS | Findings F4-F12, F18, F21-F27 fixed; residual X1-X6 below |
| R7 | Security review of Terraform | No open critical/high in scope | PASS | F6, F13, F14, F19, F20, F28-F30 fixed |
| R8 | Workflow correctness review | No open confirmed bugs in scope | PASS | F4, F11, F12, F15-F17 fixed |
| R9 | Docs match the code | No stale statements | PASS | Docs review items fixed; README, OPERATIONS, ORG_MODE, EVIDENCE_SCHEMA, POLICY_REGISTRY, ARCHITECTURE, SECURITY updated |
| R10 | CHANGELOG 2.2.0 entry covers every change since v2.1.1 | Present | PASS | `CHANGELOG.md` `[2.2.0]` with upgrade notes |
| R11 | Every confirmed bug fix has a regression test that fails before and passes after | Recorded per fix | PASS | Each fix batch reverted its code and ran the new tests (22, 16, and per-item failures recorded in the branch reports); F31 and S3 document step checked by mutation |
| R12 | Independent review of the integrated diff | No unresolved findings | PASS | Codex review + Opus regression review done and fixed. Codex confirm pass on `788a88c` found F32-F34; its confirm pass on PR #68 found two more F33 cases and checklist overclaims, fixed in `048dedb` with regression tests. Those last fixes were not re-reviewed by Codex (one confirm pass per change) |
| R13 | Full suite from a fresh install on the exact release commit | All pass, commit recorded | PASS | `a909822` (the tagged commit), 2026-12-05: fresh clone, `uv venv`, `--require-hashes` install, Windows, Python 3.12.10, Terraform 1.16.6. compileall OK, ruff clean, pytest 285 passed, `terraform fmt` OK, `validate` valid, `terraform test` 21 passed, org-mode `validate` valid |
| R14 | Live smoke test in a real AWS account: quickstart sample finding (dry_run), an approval approved and denied, and the 2.2.0 paths (approval verification, principal tag, region/account scope, S3 `ExpectedBucketOwner`, evidence `periods/` key) | Executions SUCCEEDED with the expected ledger outcomes | PASS (gaps accepted) | Run 9 in `docs/PROOF.md` on `788a88c`, owner-approved: dry-run sample, approved, denied and timed-out requests, S3 `AccountId`, dry-run findings left out of the rate limit, `periods/` export. Not run live: principal tag, region/account scope, and F32-F34. The owner accepted these as covered by unit tests only (2026-12-05). Run 10 (2026-12-23, `2754835` on `main`) then covered all of them live |

## Findings

Sources: B = baseline, D = docs review, C = workflow correctness review,
A = application security review, I = Terraform security review,
X = Codex review of the integrated diff, R = Opus regression review, L = lead review.

| ID | Source | Severity | Summary | Status |
|---|---|---|---|---|
| F1 | B | low | Dev lock dropped pytest's win32 `colorama`; Windows `--require-hashes` install failed | FIXED `0ed0309` |
| F2 | D | low | SECURITY.md: no supported versions; stale approval-limit reference | FIXED `4c718c6` |
| F3 | D | low | EVIDENCE_SCHEMA, POLICY_REGISTRY, README stale | FIXED `4c718c6`, `8adac88`, `d5608ff` |
| F4 | C, A | high | Rate limit and breaker counted non-acting findings; normal volume could pause all remediation | FIXED (rc-guardrails) |
| F5 | A | high | `BatchUpdateFindings` could retype a genuine finding past the `product` binding | FIXED (rc-ledger) |
| F6 | I | high | `external_ssm_document_arns` unvalidated; external documents run with hub privileges | FIXED validation + documented trust model (rc-iac) |
| F7 | I | medium | Task tokens in logs; approval trusted from task output alone | FIXED: logs exclude execution data; recheck verifies the reserved, execution-bound decision (`ca7367d`) |
| F8 | A | medium | `do-not-remediate` not checked on IAM principals | FIXED (rc-guardrails) |
| F9 | A | medium | Outside org mode, other accounts treated as onboarded; stale-key script lacked account check | FIXED |
| F10 | A | medium | Cross-region findings; S3 call without `ExpectedBucketOwner` | FIXED (`region_not_served`; `AccountId` parameter) |
| F11 | C | medium | `record_timeout` counted another execution's ledger item | FIXED |
| F12 | C, A | medium | Control characters in titles broke SNS subjects and the batch | FIXED |
| F13 | I | medium | S3 buckets didn't deny non-TLS | FIXED |
| F14 | I | medium | Wiz topic on `aws/sns`; key deletion window and Logs grant | FIXED |
| F15 | C | low-medium | Evidence export rolling window dropped late rows | FIXED (fixed UTC periods) |
| F16 | C | low | SSM terminal statuses; still-running recorded as plain failed | FIXED |
| F17 | C | low | `ExecuteRemediation` retry could start a playbook twice | FIXED (`ClientToken`) |
| F18 | A | low | Non-ASCII approval `sig` gave 500 | FIXED |
| F19 | I | low | Org-mode grants matched a role-name pattern | FIXED (exact six names) |
| F20 | I | low | SourceAccount on trust, mode validation, prefix length, redundant KMS grant, caller in access log | FIXED |
| F21 | L | medium | New principal tag check failed the whole finding on `NoSuchEntity` (GuardDuty sample findings, deleted users), even under dry_run; broke the quickstart smoke test | FIXED `7bcd85e` |
| F22 | X | high | IAM user/role named as the finding's resource skipped the tag check (Tagging API has no IAM tags) | FIXED `9471ed2` |
| F23 | X | medium | IAM tag reads not paginated | FIXED `9471ed2` |
| F24 | X | medium | Bare S3 bucket name skipped the denylist | FIXED `9471ed2` |
| F25 | X, R | medium | Fixed-period export would overwrite run-date evidence objects on upgrade | FIXED `0249466` (`periods/` prefix) |
| F26 | X, R | medium | 24-character `name_prefix` cap rejected working 2.1.1 deployments | FIXED `01243ff` (cap 32 = IAM role limit) |
| F27 | X | medium | External document ending `S3PublicAccessRemediation` got an unexpected `AccountId` | FIXED `25c5ada` |
| F28 | X | low | `record_timeout` eventual-consistency read; `ChangeCalendarOverrideRejected` not terminal; loose stale-key ARN parsing | FIXED `b6be527`, `25c5ada`, `7c44e5d` |
| F29 | X | low | Amazon-owned document ARNs rejected by the new validation | FIXED `01243ff` |
| F30 | X | low | Weak tftest assertions (role sets, S3 document step) | FIXED `01243ff`; S3 step assertion mutation-checked |
| F31 | R | low | `evidence_lookback_hours` changed meaning silently | FIXED: validation + upgrade note |
| F32 | X | medium | F24 incomplete: a bare bucket name of type `Other` (Wiz) routed to the S3 playbook skipped the denylist | FIXED: checked as a bucket when the policy runs the S3 playbook |
| F33 | X | medium | F27 regression: this deployment's S3 document named by ARN lost `ExpectedBucketOwner`; a bare external name with the suffix got `AccountId` | FIXED: matched against `OWNED_S3_DOCUMENT_NAME` |
| F34 | X | low | F28 incomplete: stale-key ARN parser accepted an empty partition | FIXED |

Codex findings not fixed (lead overruled): #4 duplicate finding ids in one
batch (Security Hub batches don't repeat a finding id); #5 fallback to
top-level `Types`/`Severity` (Security Hub fills `FindingProviderFields` for
AWS-integrated products; self-imported findings are held by the product
binding). #6 and #10 are upgrade steps, documented in OPERATIONS.md.

### Residual risks kept open for the owner

| ID | Severity | Item | Why not fixed in 2.2.0 |
|---|---|---|---|
| X1 | low | Step Functions execution history uses an AWS-owned key, not a CMK | Needs `encryption_configuration`, which raises the aws provider floor above `>= 5.0` |
| X2 | low | GovCloud: no FIPS endpoints set for the Lambdas (the patch-now workflow sets `AWS_USE_FIPS_ENDPOINT` for an `aws-us-gov` role since 2026-12-13); live run 11 deployed to GovCloud without them | Enabling FIPS globally could break clients without a FIPS endpoint |
| X3 | low | Ledger table has no deletion protection | Conflicts with the documented `terraform destroy` teardown; owner decision |
| X4 | low | ~~SSM automation role trust has no `aws:SourceArn`/`SourceAccount`~~ Fixed after 2.2.0 (security review 2026-12-13): `StringEquals aws:SourceAccount` and `ArnLike aws:SourceArn = arn:<partition>:ssm:*:<account>:automation-execution/*`, the form the SSM User Guide documents | Run 10 (2026-12-23) proved it live for the S3, stale-key and session-revocation roles; if another playbook fails with AccessDenied on AssumeRole, check this condition first |
| X7 | low | patch-now OIDC role trust was left to the operator | Fixed (security review 2026-12-13): `patch_now_github_repository` ships the role, trusted only for the `patch-now` environment's OIDC subject. The environment's reviewer, prevent-self-review and `main`-only branch settings are GitHub settings the owner must set (OPERATIONS.md). Run 12 (2026-12-23) signed in through the role live, without a reviewer |
| X5 | low | `scripts/decide.py` signs a request to any `*.execute-api.*` host in a link | A spoofed link leaks the access key ID and session token, not the secret key; the request can't be reused |
| X6 | low | A deny sent with a leaked task token records an unverified `decided_by` (Codex #7) | Fails safe (nothing runs); only the audit attribution of that deny is affected |

## Decisions

- **Version 2.2.0 (minor), not 2.1.2.** New playbook parameter and input
  validations; guardrail and evidence behavior changes. No interface is
  removed. The evidence object path moves to `periods/`: consumers must
  switch (upgrade note). If the owner treats that path as a public
  contract, release as 3.0.0 instead.
- **Approval verification fails closed.** In-flight approvals from the old
  definition are blocked as `approval_not_verified`; drain before upgrading.
- **Not done:** live AWS testing (needs approval), Step Functions CMK,
  GovCloud FIPS, ledger deletion protection (X1-X3; X4 fixed later).
- Checkov, tflint, Trivy and Gitleaks run in CI, not locally (owner's standing rule).
- Fixes ran as three parallel branches with disjoint file ownership
  (`rc-guardrails`, `rc-ledger`, `rc-iac`) plus one review-fix batch, all merged into `release/2.2.0`.
- Worktrees: `C:\repos\aro-release` (release), `C:\repos\aro-guardrails`,
  `C:\repos\aro-ledger`, `C:\repos\aro-iac` (merged; safe to remove).
  The owner's checkout `C:\repos\aws-remediation-orchestrator` is untouched.

## Baseline (main `227f1b1`, 2026-12-01, Windows, Python 3.12.10, Terraform 1.16.6)

- compileall OK; ruff clean; pytest 211 passed; terraform fmt OK, valid, test 5 passed.
- `pip install --require-hashes` on Windows: FAILED (F1). CI on main and #54/#63: green.

## Final verification

Commit `d5608ff`, fresh `git clone`, fresh `uv venv` + `--require-hashes` install,
Windows, Python 3.12.10, Terraform 1.16.6:

| Command | Result |
|---|---|
| `python -m compileall -q terraform tests scripts` | OK |
| `ruff check terraform tests scripts` | All checks passed |
| `pytest tests -q` | 278 passed |
| `terraform fmt -check -recursive terraform` | OK |
| `terraform init -backend=false && terraform validate` (terraform/) | Valid |
| `terraform test` (terraform/) | 21 passed, 0 failed |
| `terraform validate` (examples/org-mode) | Valid |

All of these mock AWS (boto3 clients are stubs; `terraform test` uses mock providers).

## AWS resources

Run 9 (2026-12-05) deployed 148 resources in a sandbox hub and two member accounts, plus a test-user StackSet in the management account, and destroyed them the same day. A read-back found nothing left except customer managed keys pending deletion. See `docs/PROOF.md` run 9.
