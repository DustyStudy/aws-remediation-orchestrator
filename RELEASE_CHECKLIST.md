# Release checklist: 2.3.0

Release branch: `release/2.3.0`, cut from `main` at `f2af7e3` (v2.2.0 plus
#65, #66, #69 to #77 and #80 to #85). Updated 2026-12-23. **Released:** tag
`v2.3.0` on `b821c27` (PR #86's merge), 2026-12-23. The 2.2.0 checklist this
file replaces is in git history at `f2af7e3`.

There is no open issue or pull request besides the release. Supported
environments: Terraform >= 1.5 (>= 1.7 for `terraform test`), Python 3.12
Lambda runtime, AWS commercial and GovCloud partitions, single-account and
org mode.

Status: `PASS`, `FAIL`, `OPEN` (not yet run), `BLOCKED` (needs owner action).

## Criteria

| ID | Check | Expected outcome | Status | Evidence / blocker |
|---|---|---|---|---|
| R1 | compileall, ruff, pytest | All pass | PASS | Release branch, Windows, Python 3.12: compileall OK, ruff clean, 372 passed |
| R2 | `terraform fmt -check`, `init -backend=false`, `validate`, `test`; `examples/org-mode` validate | All pass | PASS | Fresh clone of `9c948f0` (no Terraform change since), Terraform 1.16.6: fmt OK, valid, 33 test runs passed, org-mode valid. CI repeats all but org-mode on 1.17.2 |
| R3 | CI on the release PR | All green | PASS | PR #86 at `693d686`: Python, Terraform, CodeQL, Gitleaks, Trivy and zizmor green |
| R4 | `pip install --require-hashes -r requirements-dev.txt` on Linux (CI) and Windows | Installs | PASS (Linux) | The CI Python job (R3). Windows not repeated for 2.3.0 |
| R5 | Docs match the code | No stale statements | PASS | README, OPERATIONS (upgrade steps), ORG_MODE, SECURITY and PROOF updated for 2.3.0 |
| R6 | CHANGELOG 2.3.0 entry covers every change since v2.2.0 | Present | PASS | `[2.3.0]` checked against `git log v2.2.0..f2af7e3` |
| R7 | Independent review of the code since v2.2.0 | No unresolved findings | PASS | Codex review of the full diff: one confirmed defect, F1 below. It also reported `live_test_intake.py` as missing; the file is in the repository and was left out of the review copy. Codex reviewed #85 separately |
| R8 | Live tests in real AWS accounts | Expected outcomes | PASS (gaps below) | Runs 10 to 12 in `docs/PROOF.md`: commercial hub and two members, GovCloud hub and one member, the Wiz bridge and patch now. Changed after run 12: a test output of the Wiz bridge module, the live-test script, and F1, which has unit tests only |
| R9 | Full suite from a fresh clone and hash-pinned install on the release commit | All pass | PASS (CI) | CI on `b821c27`, the tagged commit, before tagging: Lint and Security Scan (hash-pinned install, full suite), Security Scan, CodeQL and Scorecard green |

## Findings

| ID | Severity | Summary | Status |
|---|---|---|---|
| F1 | low (Codex: high) | `patch_now.py` read the `do-not-remediate` tag when it listed the nodes, not before each start, so a node tagged in between was still patched | FIXED: checked again before every start; regression test fails on the old script. Rated low because each account's nodes are listed just before its runs start. Codex's confirm pass noted that a tag added in the instant between the check and the start call is still missed; accepted, as in the pipeline's own recheck |

## Not tested live

- The payload a real Wiz tenant sends.
- The Wiz response action (`scripts/wiz-response-action`) in a real Wiz tenant with Outpost Lite; its action format comes from public examples only.
- The Wiz response action against a live deployment: `examples/org-mode/live_test_wiz_action.py` runs it with a stand-in for the `wiz` package, and has not been run yet.
- Patching more than one node in waves (`max_concurrency`, `max_errors`), and `NoReboot`.
- The `patch-now` environment's reviewer, prevent-self-review and branch rules, which GitHub enforces.
- The Wiz bridge and patch now in GovCloud.
- An Identity Center permission set as the approver.

## Residual risks kept open for the owner

| ID | Severity | Item | Why not fixed in 2.3.0 |
|---|---|---|---|
| X1 | low | Step Functions execution history uses an AWS-owned key, not a CMK | Needs `encryption_configuration`, which raises the aws provider floor above `>= 5.0` |
| X2 | low | GovCloud: no FIPS endpoints set for the Lambdas (the patch-now workflow sets `AWS_USE_FIPS_ENDPOINT` for an `aws-us-gov` role); live run 11 deployed to GovCloud without them | Enabling FIPS globally could break clients without a FIPS endpoint |
| X3 | low | Ledger table has no deletion protection | Conflicts with the documented `terraform destroy` teardown; owner decision |
| X5 | low | `scripts/decide.py` signs a request to any `*.execute-api.*` host in a link | A spoofed link leaks the access key ID and session token, not the secret key; the request can't be reused |
| X6 | low | A deny sent with a leaked task token records an unverified `decided_by` | Fails safe (nothing runs); only the audit attribution of that deny is affected |
| X8 | low | A patch run longer than the poll deadline stays `InProgress` in the ledger (run 12) | The Automation execution has the result; the ledger does not follow it |
| X9 | low | Deploying again under the same name within seven days of a destroy fails on the reserved secret names (runs 3 and 12) | The recovery window protects the signing secret; use another `name_prefix` or wait |

X4 and X7 of the 2.2.0 checklist are fixed in 2.3.0.

## Decisions

- **Version 2.3.0 (minor).** New playbook, workflow, variables and outputs.
  No variable or output is removed.
- Checkov, tflint, Trivy and Gitleaks run in CI, not locally (owner's standing rule).

## AWS resources

Runs 10, 11 and 12 (2026-12-23) were destroyed the same day. A read of each
account found only secrets and customer managed keys scheduled for deletion.
