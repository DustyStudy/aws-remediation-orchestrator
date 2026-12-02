# Release checklist: 2.1.2

Release branch: `release/2.1.2`, cut from `main` at `227f1b1` (v2.1.1 plus #61, #62).
No roadmap or release plan exists, so the criteria come from the documented
behavior (README, docs/, CHANGELOG) and the CI gates in `.github/workflows/`.

Status: `PASS`, `FAIL`, `OPEN` (not yet run), `BLOCKED` (needs owner action).

## Criteria

| ID | Check | Expected outcome | Status | Evidence / blocker |
|---|---|---|---|---|
| R1 | `python -m compileall -q terraform tests scripts`, `ruff check terraform tests scripts`, `pytest tests/ -q` | All pass | OPEN | |
| R2 | `terraform fmt -check -recursive terraform`, `terraform init -backend=false`, `validate`, `test` | All pass | OPEN | |
| R3 | CI on the release PR: Python, Terraform (fmt/validate/test/tflint/Checkov), CodeQL, Gitleaks, Trivy, zizmor | All required checks green | OPEN | |
| R4 | `pip install --require-hashes -r requirements-dev.txt` works on Linux (CI) and Windows | Installs | OPEN | |
| R5 | Open Dependabot updates (#54 pip, #63 actions) reviewed and integrated | On the release branch, checks green | OPEN | |
| R6 | Security review of Lambda, playbook and CLI Python (trust boundaries: finding content, approval links, callback, cross-account, Wiz webhook) | No open critical/high in scope | OPEN | |
| R7 | Security review of Terraform (IAM least privilege, trust policies, partition, KMS, S3, API Gateway, logging) | No open critical/high in scope | OPEN | |
| R8 | Workflow correctness review (state machine vs handlers, ledger, timeouts, evidence export) | No open confirmed bugs in scope | OPEN | |
| R9 | Docs match the code (README, docs/, CHANGELOG, SECURITY.md, tfvars examples) | No stale statements | OPEN | |
| R10 | CHANGELOG has a 2.1.2 entry covering every change since v2.1.1 | Present | OPEN | |
| R11 | Every confirmed bug fix has a regression test that fails before and passes after | Recorded per fix | OPEN | |
| R12 | Independent review of the integrated diff | No unresolved findings | OPEN | |
| R13 | Full suite from a fresh install on the exact release commit | All pass, commit recorded | OPEN | |
| R14 | Live smoke test in a real AWS account (quickstart sample finding; approval path) | Execution SUCCEEDED, ledger item written | BLOCKED | Needs owner approval: deploys AWS resources and incurs cost |

## Findings

| ID | Source | Severity | Summary | Status | Fix / evidence |
|---|---|---|---|---|---|
| F1 | Baseline | low | Dependabot's lock regeneration dropped pytest's win32-only `colorama`, so `--require-hashes` installs fail on Windows | FIXED | `0ed0309`; regenerated with the documented `uv pip compile --universal` command |

## Decisions

- Release as 2.1.2 (patch): only fixes, docs and dependency updates are in scope.
- Checkov, tflint, Trivy and Gitleaks run in CI, not locally (owner's standing rule).
- Release worktree at `C:\repos\aro-release`; the owner's checkout at
  `C:\repos\aws-remediation-orchestrator` (branch `docs/flowise-port-3000`) is untouched.

## Baseline (main `227f1b1`, 2026-12-01, Windows, Python 3.12.10, Terraform 1.16.6)

- compileall: OK. ruff: all checks passed. pytest: 211 passed.
- terraform fmt: OK. validate: valid. test: 5 passed.
- `pip install --require-hashes` on Windows: FAILED (F1).
- CI on main and on Dependabot PRs #54, #63: green.
