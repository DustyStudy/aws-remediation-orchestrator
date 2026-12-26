# aws-remediation-orchestrator

[![Lint and Security Scan](https://github.com/DustyStudy/aws-remediation-orchestrator/actions/workflows/lint-and-scan.yml/badge.svg)](https://github.com/DustyStudy/aws-remediation-orchestrator/actions/workflows/lint-and-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![AWS](https://img.shields.io/badge/AWS-partition--aware%20(live--tested%20in%20GovCloud)-orange)](docs/PROOF.md)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/aws-remediation-orchestrator/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/aws-remediation-orchestrator)

An event-driven engine that turns AWS Security Hub findings into
**governed, auditable** remediation - policy-driven routing, blast-radius
guardrails, a human approval gate for disruptive actions, and a
compliance-evidence export - built on Step Functions, Lambda, and SSM
Automation. Terraform builds ARNs for the selected AWS partition, including GovCloud. The [live deployment record](docs/PROOF.md) covers commercial AWS and GovCloud.

[Follow one finding from detection to evidence](docs/CASE-STUDY.md).

**At a glance**

- **Problem:** auto-remediation that acts on every finding can do more damage
  than the finding. Teams need a human in the loop for disruptive fixes.
- **Approach:** one pipeline with a policy registry, rate limits, a circuit
  breaker, an email approval gate and an audit ledger.
- **Result:** [end-to-end runs in real AWS accounts](docs/PROOF.md):
  once in a single account, then across the accounts of an AWS
  organization, where all seven playbooks changed real resources.
  The runs found defects that `terraform validate`, tflint, Checkov, ruff
  and pytest all missed, including an approval callback and a circuit
  breaker that could never succeed. All are fixed, and the proof doc lists
  what the runs did not cover.

## What's new in 2.3.0

- **Windows patching.** A seventh playbook, `PatchWindowsInstance`, and a
  [Patch now](docs/OPERATIONS.md#patch-now) workflow that patches every
  managed Windows server in the hub and member accounts.
- **Wiz findings can act on real resources.** `wiz_finding_bridge` tells the
  bridge where your payload names the resource, and a Wiz CVE can lead to a
  patch in the member account that owns the instance, after approval.
- **Live-tested in AWS GovCloud**, and playbook roles now trust only
  automation runs in their own account.

Read [Upgrade to 2.3.0](docs/OPERATIONS.md#upgrade-to-230) first, and the
[changelog](CHANGELOG.md) for everything else.

## How it works

A 112-second film (narrated):

https://github.com/user-attachments/assets/337783d2-f770-44df-a4ab-8a8939b362cb

<details>
<summary>Transcript</summary>

A security alert. And an automatic fix comes down. But the alert was wrong. And that was your checkout server. The fix
did more damage than the problem.

This is AWS Remediation Orchestrator. Every Security Hub finding in scope is checked, against your policy, and three
guardrails, before anything is touched.

Take a low-risk one. SSH, open to the whole internet. You set this policy to auto. So the fix runs on its own. It
removes that one rule. The narrower rule stays.

Now, a disruptive one. GuardDuty flags a server. The fix would isolate it from the network. So nothing moves. It waits
for a person. And no answer in time, counts as no. Approved. And even now, the guardrails are checked again. Only then,
a snapshot. And isolation.

Some things should never be touched. Tag them, and the fix never starts. And when a noisy detector floods in, the rate
limit holds. Extra fixes are blocked. If it keeps coming, the circuit breaker trips. And everything pauses.

Every decision lands in an audit ledger, exported as compliance evidence.

Seven playbooks come built in. One deployment, for a whole AWS organization. Wiz findings too, if you want them.
Live-tested in commercial AWS, and in GovCloud.

Start in dry run. It records what it would do, and changes nothing.

Free, and open source. Nothing moves, until it should.

The film shows v2.3.0. The opening accident is an illustration, and the flood is simulated with the release's own
limiter. [docs/PROOF.md](docs/PROOF.md) lists what the live runs covered and what they did not.

</details>

```mermaid
flowchart TB
  SH["Security Hub finding<br/>GuardDuty, Config, Inspector, Wiz"] --> EB["EventBridge rule"]
  LEDGER[("Audit ledger<br/>DynamoDB")]
  EXPORT["Scheduled evidence export"]
  S3[("S3 evidence bucket")]
  EB --> N
  subgraph SFN["Step Functions state machine"]
    N["Normalize ASFF"] --> P["Look up policy<br/>DynamoDB registry"]
    P --> G{"Guardrails<br/>circuit breaker, rate limit,<br/>do-not-remediate tag"}
    G -- pass --> M{"Policy mode"}
    M -- approval_required --> A["Review link + IAM POST<br/>waitForTaskToken"]
    M -- auto --> X["Run SSM Automation playbook"]
    A -- "approved, guardrails rechecked" --> X
  end
  G -- blocked --> LEDGER
  M -- "ignore / dry_run" --> LEDGER
  A -- "denied / timeout" --> LEDGER
  X --> LEDGER
  LEDGER --> EXPORT --> S3
```

Every finding in a batch follows the policy pipeline, with up to five active
findings at once. Decisions and handled failures are written to the ledger;
independent workflow alarms cover failures that prevent ledger delivery.
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) has the full state list and
the known limitations.

## Why this exists

Standalone auto-remediation scripts each detect and fix one thing, with
no shared policy layer, approval gate, or audit trail across them.

This repo puts every Security Hub finding through one pipeline instead.
A **policy registry**, not each playbook's own code, decides whether a
match runs automatically, waits for a human, only logs what it would do,
or is ignored. A **circuit breaker and per-policy rate limit** cap how
much damage a misconfigured detector (or this system itself) can do.
Decisions and handled failures are written to an **audit ledger** that
exports as compliance evidence. It ships seven playbooks and can dispatch
to a playbook owned by another deployment via
`external_ssm_document_arns`. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full picture.

## What's in the box

| Piece | What it does |
|---|---|
| **Policy registry** (DynamoDB) | Matches a finding's ASFF type, generator or CVE (and optionally its resource type and the product that raised it) against rules that set mode, target playbook, NIST 800-53 mapping, and rate limit. See [`docs/POLICY_REGISTRY.md`](docs/POLICY_REGISTRY.md). |
| **Guardrails** | Org-wide circuit breaker (one SSM parameter), per-policy hourly rate limit on acting (`auto`, `approval_required`) policies with auto-trip on a detector storm, and a `do-not-remediate` tag denylist: resources through the Resource Groups Tagging API, IAM users and roles through IAM's own tags. A deployment acts only on findings from its own region and from its own or onboarded member accounts. |
| **Approval flow** | `approval_required` policies pause the state machine (`waitForTaskToken`) and email signed review links; decisions require an IAM-authenticated POST; a timeout with no response is treated as a deny. Before a playbook runs, the approval is checked against the decision the callback recorded for this execution, and the guardrails are checked again. |
| **Remediation execution** | Starts the policy's SSM Automation document and polls it to completion. |
| **Audit ledger** (DynamoDB) | One record per execution outcome - skipped, blocked, denied, dry-run, executed, failed, or timed out - with the guardrail result and NIST control mapping that produced it. |
| **Evidence export** (S3, scheduled) | Rolls the ledger up into [`grc-evidence-automation`](https://github.com/DustyStudy/grc-evidence-automation)-shaped JSON documents, one per fixed UTC period, under `remediation-orchestrator/periods/<period start>/` (since 2.2.0). See [`docs/EVIDENCE_SCHEMA.md`](docs/EVIDENCE_SCHEMA.md). |
| **Seven owned playbooks** | See [Playbooks](#playbooks). |
| **Org mode (optional)** | `org_member_account_ids` turns one deployment in the Security Hub delegated administrator account into the orchestrator for the organization: a playbook runs in the member account that owns the resource, through roles created there by [`terraform/modules/playbook-roles`](terraform/modules/playbook-roles). See [`docs/ORG_MODE.md`](docs/ORG_MODE.md). |
| **Wiz intake (optional)** | `enable_wiz_finding_bridge = true` deploys a webhook endpoint that imports Wiz findings into Security Hub, so they enter the same pipeline. See [`terraform/modules/wiz-finding-bridge`](terraform/modules/wiz-finding-bridge/README.md). |
| **Wiz response action (optional)** | A custom action for Wiz Remediation and Response (Outpost Lite) that hands one resource to this pipeline by importing a finding in the account that owns it. Not yet run in a real Wiz tenant. See [`scripts/wiz-response-action`](scripts/wiz-response-action/README.md). |

### Playbooks

Each is an SSM Automation document this repo owns. Point a policy item's
`action_document` at the name from the `playbook_document_names` output.
The suggested mode is what `terraform.tfvars.example` seeds.

| Playbook | What it does | Suggested mode |
|---|---|---|
| `S3PublicAccessRemediation` | Re-applies S3 Block Public Access on the bucket. | `auto` |
| `RevokeOpenSshRdpIngress` | Revokes security group rules that open SSH, RDP, a database port or a self-hosted AI server port (`open_ingress_revoke_ports`: 22, 3389, 1433, 1521, 3306, 4000, 5432, 6379, 9200, 11434, 27017) to `0.0.0.0/0` or `::/0`. Narrower rules stay. Port 3000 (Flowise, also Grafana) is left out of the default; add it where you run Flowise. | `auto` |
| `DisableCompromisedCredentials` | Deactivates every active access key and service-specific credential (Bedrock API keys, CodeCommit and Keyspaces passwords) of the IAM user in a GuardDuty finding. | `approval_required` |
| `DeactivateStaleAccessKeys` | Deactivates only the user's keys older than 90 days or unused for 45 (Security Hub IAM.3 / IAM.22). | `approval_required` |
| `RevokeRoleSessions` | Adds the `AWSRevokeOlderSessions` deny (same as the console's "Revoke active sessions") to the role in a GuardDuty credential finding, so stolen role credentials stop working. New sessions still work. | `approval_required` |
| `IsolateCompromisedInstance` | Snapshots the instance's volumes, then moves every network interface to a per-VPC isolation security group with no inbound or outbound rules. Can also stop it. Runs on GuardDuty instance findings and on Amazon Inspector findings for chosen CVEs, such as php2shell, on an instance that can't be patched yet. | `approval_required` |
| `PatchWindowsInstance` | Checks the node is SSM-managed, online and Windows, then installs the given KBs (`AWS-InstallWindowsUpdates`) or, with none given, runs the patch baseline (`AWS-RunPatchBaseline`). Reboots if needed unless `RebootOption=NoReboot`. Runs on Amazon Inspector findings for a chosen CVE, and org-wide from the [Patch now](docs/OPERATIONS.md#patch-now) workflow. | `auto` (rate-limited) |

## Operating approvals and recovering failures

[Operations and upgrade guide](docs/OPERATIONS.md) covers approver permissions,
authenticated submissions, delivery recovery, alarms and draining existing
executions before upgrading. [The case study](docs/CASE-STUDY.md) follows one
finding through a live deployment, including a decision whose delivery fails
and is recovered.

## Quickstart

Needs Terraform >= 1.5, an AWS account with Security Hub enabled in the
target region (GuardDuty too, for the smoke test below), and an email
address you can confirm an SNS subscription from.

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Set notification_email. The example runs the S3 public-access and
# open-ingress policies in auto mode, which changes resources. Review
# docs/POLICY_REGISTRY.md first, or set them to dry_run.
# New accounts often have a Lambda concurrency limit of 10. Check with
# `aws lambda get-account-settings`; if it is under ~150, also set
# enable_lambda_reserved_concurrency = false.
terraform init
terraform apply
```

Confirm the SNS subscription email, then push a sample finding through:

```bash
DETECTOR=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty create-sample-findings --detector-id "$DETECTOR" \
  --finding-types "Policy:IAMUser/RootCredentialUsage"

# Security Hub ingests it in 1-2 minutes. Then:
aws stepfunctions list-executions \
  --state-machine-arn "$(terraform output -raw state_machine_arn)" --max-results 5
aws dynamodb scan --table-name "$(terraform output -raw remediation_ledger_table_name)" \
  --max-items 5
```

Expect a `SUCCEEDED` execution and a ledger entry. The sample finding matches
no specific rule, so it falls through to the `default` policy and is recorded
as `dry_run`. Nothing in the account is changed.

To pause every remediation at once, set the circuit breaker:

```bash
aws ssm put-parameter --overwrite --value true \
  --name "$(terraform output -raw circuit_breaker_parameter_name)"
```

Tear down with `terraform destroy`. Set `evidence_bucket_force_destroy = true`
first, or empty the evidence bucket. [`docs/OPERATIONS.md`](docs/OPERATIONS.md)
walks through approving or denying a request with `scripts/decide.py`.

## Testing

```bash
pip install --require-hashes -r requirements-dev.txt   # Python 3.12, Linux lock
bash scripts/check.sh            # everything below, quiet on success
bash scripts/check.sh python     # compileall, ruff, pytest
bash scripts/check.sh terraform  # terraform fmt, init, validate, test (Terraform 1.17.2)
```

`terraform init` downloads the AWS, archive and random providers from the
registry; nothing calls AWS (`terraform test` uses mock providers). The two
required CI jobs in `.github/workflows/lint-and-scan.yml` run
`scripts/check.sh python` and `scripts/check.sh terraform` on every push and
PR; the Terraform job also runs TFLint and Checkov, which stay CI-only.

In Claude Code cloud sessions a Stop hook (`.claude/hooks/on-stop.sh`) runs
`scripts/check.sh` and sends failures back to Claude, giving up after 3
tries. `.claude/settings.json` denies Claude's Edit tool on the hook, the
settings and `scripts/check.sh`; that is a guardrail only (a shell command
can still write them), and the required CI jobs are the gate. `REVIEW.md`
holds the rules for Claude Code Review, and `.github/CODEOWNERS` lists the
risky paths.
`security-scan.yml` (Gitleaks, Trivy, zizmor) and `codeql.yml` run alongside.

**Latest results (2.3.0, 2026-12-23):**
compileall, ruff, pytest (372 passed), `terraform fmt`, `validate` and `test` (33 runs passed) all
pass. These mock AWS. Live runs 10 to 12 deployed this version's code to
commercial AWS and GovCloud, except one patch-now tag check added after them.
[`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md) has the evidence and the
checks still open.

## What the live runs check

`terraform validate`, tflint, Checkov, ruff and pytest run on every PR. Live
runs are a separate layer, because some behavior is decided by AWS only when
the call is made:

| Decided at call time | What the live run showed | In the code now |
|---|---|---|
| Which ARN a service authorizes an action against | SSM checks `StartAutomationExecution` against `document/<name>` and `automation-execution/*`, not the `automation-definition/` ARN that Terraform exports | The execution roles name both ARN forms |
| KMS permissions on a write path | Overwriting the circuit breaker's SecureString parameter needs `kms:Encrypt`, in addition to the decrypt permissions the read path uses | `kms:Encrypt` granted to the guardrail role, and the handler logs the cause of a failed write |
| How DynamoDB parses an expression | `consumed` is a reserved word, so the approval callback's update raised `ValidationException` instead of the conditional-check error the handler caught | `ExpressionAttributeNames` in both expressions |
| Account quotas | A new account's Lambda concurrency limit can be 10, below the reserved concurrency the functions asked for | `enable_lambda_reserved_concurrency` |

Twelve runs so far. The first, in one account, carried a real finding through a
real human deny click. The second ran org mode across four accounts:
playbooks remediated real buckets, a security group and a role in three
accounts, and the rate limit, circuit breaker, tag denylist and evidence
export all fired. The third ran the remaining three playbooks in member
accounts: it deactivated real access keys, isolated a running instance,
and recorded a denied and a timed-out approval. The fourth ran the
IAM-authenticated approval flow, recovered a failed delivery and processed a
three-finding batch. [`docs/PROOF.md`](docs/PROOF.md) has the evidence for each
claim and what the runs did not cover.

Run 5 (2026-11-24) tested the release candidate, `68cb528`. A circuit
breaker set while an approval waited stopped the approved playbook. A
self-imported copy of a GuardDuty finding no longer matched a GuardDuty-only
rule. A Bedrock API key was deactivated.

Run 6 (2026-11-24) tested the 2.0.0 release, `0740fab`. A real Amazon
Inspector CVE finding matched a CVE rule and, once approved, isolated the
instance. The aborted and failed execution alarms reached a queue through
the encrypted notifications topic.

Run 7 (2026-11-24) tested the 2.0.1 release, `18f7e74`. A burst of 500
findings against a Lambda concurrency limit of 10 was throttled 2,155 times,
and all 500 executions still succeeded, with one ledger item per finding.

Run 8 (2026-11-24) tested the 2.1.0 release, `f28e775`. An execution still
waiting for approval at its time limit was stopped without remediating, and
the `ExecutionsTimedOut` alarm notification arrived.

Run 9 (2026-12-05) tested the 2.2.0 candidate, `788a88c`. IAM-signed
approve, deny and timeout recorded who decided, the S3 playbook passed the
bucket owner, dry-run findings stayed out of the rate limit, and evidence
was exported under `periods/`.

Run 10 (2026-12-23) tested `main` after 2.2.0, `2754835`. An approver role
holding only `execute-api:Invoke` on the approval route approved a request
and could do nothing else that was tried. The fixes made after run 9 held, and
all seven findings of a timed-out execution were recorded. The deployment's
fixed cost is about $2.70 a month, and a dry-run finding costs about
[$0.00025](docs/PROOF.md#cost).

Run 11 (2026-12-23) repeated those checks in AWS GovCloud (`us-gov-west-1`),
with one hub and one member. All of them held, and the evidence export
matched the ledger.

Run 12 (2026-12-23) tested the Wiz bridge and patch now. Made-up Wiz issues
reached a playbook in the hub and, once approved, one in a member account. The
patch-now workflow signed in from GitHub and installed real Windows updates.
It found four defects, all fixed. A real Wiz tenant's payload is untested.

## Repository layout

```
aws-remediation-orchestrator/
├── terraform/
│   ├── lambda/
│   │   ├── common/python/remediation_common/  # shared logic, packaged as a Lambda layer
│   │   ├── normalize_finding/  lookup_policy/  check_guardrails/
│   │   ├── request_approval/   approval_callback/  execute_remediation/
│   │   └── record_ledger/      record_timeout/  export_evidence/
│   ├── ssm-documents*.tf        # the seven playbooks this repo owns
│   ├── ssm-documents/scripts/   # their inline aws:executeScript steps
│   ├── modules/playbook-roles/  # the playbooks' IAM roles; also applied in member accounts (org mode)
│   ├── modules/wiz-finding-bridge/  # optional Wiz webhook intake
│   ├── stepfunctions.tf         # the state machine definition
│   ├── eventbridge.tf           # Security Hub ingestion
│   ├── api-gateway.tf           # approval callback endpoint
│   ├── dynamodb.tf              # policy registry, rate limits, pending approvals, ledger
│   ├── kms-data.tf / lambda-common.tf / secrets.tf / s3.tf / ssm-parameter.tf
│   └── terraform.tfvars.example
├── examples/org-mode/           # hub and two member accounts, with a live test script
├── scripts/check.sh             # the fast checks CI and the Claude Code Stop hook run
├── scripts/decide.py            # approver CLI: IAM-signed approve/deny
├── scripts/patch_now.py         # org-wide emergency Windows patching (Patch now workflow)
├── scripts/wiz-response-action/ # optional Wiz custom response action: hand a resource to the orchestrator
├── tests/                       # pytest unit tests
└── docs/
    ├── ARCHITECTURE.md
    ├── CASE-STUDY.md
    ├── OPERATIONS.md
    ├── ORG_MODE.md
    ├── POLICY_REGISTRY.md
    ├── EVIDENCE_SCHEMA.md
    ├── PROOF.md
    └── proof/                   # evidence JSON from the live runs
```

## License

[MIT](LICENSE)
