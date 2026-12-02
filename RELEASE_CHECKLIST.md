# Release checklist: 2.2.0

Release branch: `release/2.2.0`, cut from `main` at `227f1b1` (v2.1.1 plus #61, #62).
Updated 2026-12-01. The 2.0.0 checklist this file replaces is in git history at `c0af45f`.

There is no roadmap, milestone or open issue. Scope: every change since v2.1.1,
the open Dependabot updates, and the bugs and vulnerabilities found by the
release reviews below. Supported environments (from README and docs):
Terraform >= 1.5 (>= 1.7 for `terraform test`), Python 3.12 Lambda runtime,
AWS commercial and GovCloud partitions, single-account and org mode.

Status: `PASS`, `FAIL`, `OPEN` (not yet run), `BLOCKED` (needs owner action).

## Criteria

| ID | Check | Expected outcome | Status | Evidence / blocker |
|---|---|---|---|---|
| R1 | `python -m compileall -q terraform tests scripts`, `ruff check terraform tests scripts`, `pytest tests/ -q` | All pass | OPEN | Baseline PASS (211 passed) |
| R2 | `terraform fmt -check -recursive terraform`, `init -backend=false`, `validate`, `test`; `examples/org-mode` validates | All pass | OPEN | Baseline PASS (5 test runs) |
| R3 | CI on the release PR: Python, Terraform (fmt/validate/test/tflint/Checkov), CodeQL, Gitleaks, Trivy, zizmor | All green | OPEN | |
| R4 | `pip install --require-hashes -r requirements-dev.txt` works on Linux (CI) and Windows | Installs | OPEN | Windows fixed in `0ed0309` (F1) |
| R5 | Dependabot #54 (pip) and #63 (actions) integrated | On the release branch, checks green | OPEN | Merged into the branch (`06f8526`, `125bd9f`); tests pass locally |
| R6 | Security review of Lambda, playbook and CLI Python | No open critical/high in scope | OPEN | Review done; fixes in progress |
| R7 | Security review of Terraform | No open critical/high in scope | OPEN | Review done; fixes in progress |
| R8 | Workflow correctness review | No open confirmed bugs in scope | OPEN | Review done; fixes in progress |
| R9 | Docs match the code | No stale statements | OPEN | First pass fixed (`4c718c6`, `8adac88`) |
| R10 | CHANGELOG 2.1.2 entry covers every change since v2.1.1 | Present | OPEN | |
| R11 | Every confirmed bug fix has a regression test that fails before and passes after | Recorded per fix | OPEN | |
| R12 | Independent review of the integrated diff | No unresolved findings | OPEN | |
| R13 | Full suite from a fresh install on the exact release commit | All pass, commit recorded | OPEN | |
| R14 | Live smoke test in a real AWS account (quickstart sample finding, approval path, and the changed guardrail/approval paths) | Execution SUCCEEDED, ledger item written, recheck verifies the approval record | BLOCKED | Needs owner approval: deploys AWS resources and incurs cost |

## Findings

Sources: B = baseline, D = docs review, C = workflow correctness review,
A = application security review, I = Terraform security review.

| ID | Source | Severity | Summary | Owner | Status |
|---|---|---|---|---|---|
| F1 | B | low | Dependabot's lock regeneration dropped pytest's win32-only `colorama`; `--require-hashes` installs failed on Windows | lead | FIXED `0ed0309` |
| F2 | D | low | SECURITY.md said no versioned releases and cited a docstring for approval limits that no longer exists | lead | FIXED `4c718c6` |
| F3 | D | low | EVIDENCE_SCHEMA missing `timed_out`; POLICY_REGISTRY missing `UserName`; README approval link, install command, CI list and layout stale | lead | FIXED `4c718c6`, `8adac88` |
| F4 | C, A | high | Rate limit and breaker auto-trip count `dry_run`/`ignore`/severity-floored findings; normal finding volume can pause all remediation org-wide | rc-guardrails | IN PROGRESS |
| F5 | A | high | Policy matching and severity floor read `Types`/`Severity`, which `BatchUpdateFindings` can rewrite on a genuine AWS finding, bypassing the `product` binding | rc-ledger | IN PROGRESS |
| F6 | I | high | `external_ssm_document_arns` unvalidated; external documents run with hub privileges | rc-iac | IN PROGRESS |
| F7 | I | medium | Task tokens written to Step Functions logs; the state machine trusts the task output alone, so log read + `SendTaskSuccess` can approve and forge the approver | rc-guardrails | IN PROGRESS |
| F8 | A | medium | `do-not-remediate` not checked on the IAM user/role the credential playbooks change | rc-guardrails | IN PROGRESS |
| F9 | A | medium | Outside org mode, findings from other accounts are treated as onboarded; `DeactivateStaleAccessKeys` doesn't check the ARN's account | rc-guardrails, rc-ledger | IN PROGRESS |
| F10 | A | medium | Cross-region findings: denylist checked in the wrong region; S3 call has no `ExpectedBucketOwner` | rc-guardrails, rc-iac | IN PROGRESS |
| F11 | C | medium | `record_timeout` counts another execution's ledger item for the same finding, leaving a timed-out finding unrecorded | rc-ledger | IN PROGRESS |
| F12 | C, A | medium | Finding title with control characters makes the SNS subject invalid, failing the whole batch | rc-ledger | IN PROGRESS |
| F13 | I | medium | S3 buckets don't deny non-TLS requests | rc-iac | IN PROGRESS |
| F14 | I | medium | Wiz bridge topic uses the AWS-managed `aws/sns` key; module key lacks explicit deletion window and has a broad Logs condition | rc-iac | IN PROGRESS |
| F15 | C | low-medium | Evidence export's rolling window drops late-written rows and overwrites on sub-daily schedules | rc-ledger | IN PROGRESS |
| F16 | C | low | SSM terminal statuses incomplete; still-running playbook recorded `failed` | rc-ledger | IN PROGRESS |
| F17 | C | low | `ExecuteRemediation` retries `Lambda.ServiceException`, which can start a playbook twice | rc-ledger | IN PROGRESS |
| F18 | A | low | Non-ASCII approval `sig` raises `TypeError` (500) instead of a clean reject | rc-guardrails | IN PROGRESS |
| F19 | I | low | Org-mode publish/KMS grants match any `${prefix}-*-automation-role` in member accounts | rc-iac | IN PROGRESS |
| F20 | I | low | Hardening: SourceAccount on Step Functions/EventBridge trust, `mode` validation, `name_prefix` length, redundant KMS `*` statement, caller in API access log | rc-guardrails, rc-iac | IN PROGRESS |

### Residual risks kept open for the owner

| ID | Severity | Item | Why not fixed in 2.1.2 |
|---|---|---|---|
| X1 | low | Step Functions execution history uses an AWS-owned key, not a CMK | Needs `encryption_configuration`, which raises the aws provider floor above `>= 5.0` (a compatibility change) |
| X2 | low | GovCloud: no FIPS endpoints set for the Lambdas; the live record covers commercial AWS only | Can't be verified without a GovCloud account; enabling FIPS globally could break clients whose service lacks a FIPS endpoint |
| X3 | low | Ledger table has no deletion protection | Conflicts with the documented `terraform destroy` teardown; needs an owner decision |
| X4 | low | SSM automation role trust has no `aws:SourceArn`/`SourceAccount` | Unverified against live SSM; a wrong condition breaks every playbook |
| X5 | low | `scripts/decide.py` signs a request to any `*.execute-api.*` host in a link | A spoofed link leaks the access key ID and session token but not the secret key, so the request can't be replayed or reused |

## Decisions

- Release as 2.2.0 (minor), not 2.1.2: it adds a playbook parameter and new
  input validations, and changes guardrail and evidence-period behavior. The
  guardrail changes tighten behavior (fewer actions allowed) without changing
  any interface.
- Checkov, tflint, Trivy and Gitleaks run in CI, not locally (owner's standing rule).
- Fixes run as three parallel branches with disjoint file ownership
  (`rc-guardrails`, `rc-ledger`, `rc-iac`), merged into `release/2.2.0`.
- Release worktree: `C:\repos\aro-release`. The owner's checkout at
  `C:\repos\aws-remediation-orchestrator` (branch `docs/flowise-port-3000`) is untouched.

## Baseline (main `227f1b1`, 2026-12-01, Windows, Python 3.12.10, Terraform 1.16.6)

- compileall: OK. ruff: all checks passed. pytest: 211 passed.
- terraform fmt: OK. validate: valid. test: 5 passed.
- `pip install --require-hashes` on Windows: FAILED (F1).
- CI on main and on Dependabot PRs #54, #63: green.
