# AWS Remediation Orchestrator

**Fix AWS security findings automatically, without letting a fix cause the outage.**

Auto-remediation that acts on every alert can do more damage than the alert. AWS Remediation Orchestrator puts each Security Hub finding through your policy, three guardrails and, for disruptive fixes, a person, before it touches anything. It is for teams that want findings closed across one AWS account or a whole organization, with a record of every decision.

[Quick start](#quick-start) · [How it works](#how-it-works) · [Results](#proven) · [Docs](#documentation)

[![Release](https://img.shields.io/github/v/release/DustyStudy/aws-remediation-orchestrator)](https://github.com/DustyStudy/aws-remediation-orchestrator/releases/latest)
[![Lint and Security Scan](https://github.com/DustyStudy/aws-remediation-orchestrator/actions/workflows/lint-and-scan.yml/badge.svg)](https://github.com/DustyStudy/aws-remediation-orchestrator/actions/workflows/lint-and-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/aws-remediation-orchestrator/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/aws-remediation-orchestrator)

Watch it handle a safe fix, a risky one and a flood of alerts, in 112 seconds:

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

<a name="quickstart"></a>

## Quick start

You need Terraform 1.5+, an AWS account with Security Hub and GuardDuty enabled in the target region, and an email address that can confirm an SNS subscription.

> [!WARNING]
> **The example file is not dry run as shipped.** It puts S3 public access, open ingress (SSH, RDP, database and AI server ports) and one Windows patching policy in `auto` mode. Those change real resources, and patching can reboot a server. The `sed` line below sets every policy to `dry_run`.

```bash
git clone https://github.com/DustyStudy/aws-remediation-orchestrator
cd aws-remediation-orchestrator/terraform

# Every policy in dry run: findings are logged, no resource is changed.
sed -E 's/"(auto|approval_required)"/"dry_run"/' terraform.tfvars.example > terraform.tfvars

# Edit terraform.tfvars: set notification_email.
# New accounts often have a Lambda concurrency limit of 10. Check with
# `aws lambda get-account-settings`; if it is under ~150, also set
# enable_lambda_reserved_concurrency = false.
terraform init
terraform apply
```

Confirm the SNS subscription email (that address gets every ledger entry), then push a sample finding through:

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

Expect a `SUCCEEDED` execution and a ledger entry recorded as `dry_run`. When you trust what you see, [review the policies](docs/POLICY_REGISTRY.md), then set one at a time to `approval_required` or `auto` and apply again.

**Pause every remediation at once** with the circuit breaker:

```bash
aws ssm put-parameter --overwrite --value true \
  --name "$(terraform output -raw circuit_breaker_parameter_name)"
```

**Tear down** by setting `evidence_bucket_force_destroy = true` in `terraform.tfvars`, running `terraform apply`, then `terraform destroy`. This permanently deletes the stored evidence and access logs. Or leave it `false` and empty both the evidence and access-logs buckets first, including all object versions and delete markers. S3 can deliver access logs hours later, so if the destroy stops on a non-empty bucket, empty it and run the destroy again. For one deployment across an organization, see [org mode](docs/ORG_MODE.md).

## What you get

- **You decide what runs by itself.** Each policy is `auto`, `approval_required`, `dry_run` or `ignore`. An unmatched finding falls to a dry-run default.
- **A bad detector can't run wild.** Hourly rate limits block the excess, and a flood trips a circuit breaker that pauses everything.
- **Some resources are never touched.** Tag them `do-not-remediate=true` and the fix never starts.
- **Disruptive fixes wait for a person.** Approvers get a signed link and decide with their own IAM identity. No answer counts as no, and the breaker and tag are checked again after a yes.
- **Every decision is evidence.** Outcomes land in an audit ledger with NIST 800-53 mappings, exported to S3 on a schedule.
- **One deployment covers the organization.** Playbooks run in the member account that owns the resource.
- **Wiz findings can join the same pipeline**, through an optional webhook.

<a name="playbooks"></a>

Seven playbooks are included ([details](docs/PLAYBOOKS.md)):

| Playbook | What it fixes | Suggested mode |
|---|---|---|
| `S3PublicAccessRemediation` | Buckets without Block Public Access | `auto` |
| `RevokeOpenSshRdpIngress` | SSH, RDP, database and AI server ports open to the internet | `auto` |
| `PatchWindowsInstance` | Windows servers with a chosen CVE | `auto`, rate-limited |
| `DisableCompromisedCredentials` | An IAM user's compromised keys | `approval_required` |
| `DeactivateStaleAccessKeys` | Old or unused access keys | `approval_required` |
| `RevokeRoleSessions` | Stolen role credentials | `approval_required` |
| `IsolateCompromisedInstance` | A compromised EC2 instance: snapshot, then cut off its network | `approval_required` |

## How it works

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

Security Hub sends a finding to EventBridge, which starts one Step Functions execution. The policy registry, not the playbook, decides what happens next. Handled failures are written to the ledger too, and separate alarms cover the ones that never reach it. [Architecture](docs/ARCHITECTURE.md) has the full state list, and the [case study](docs/CASE-STUDY.md) follows one finding from detection to evidence.

<a name="testing"></a>

## Proven

[Twelve live runs](docs/PROOF.md) in the author's own AWS accounts, commercial and GovCloud, each checked against AWS's own records. They found defects that static checks and unit tests had missed. Those are fixed, and each one is written up.

- **All seven playbooks** changed real resources in live runs.
- **A burst of 500 findings** against a Lambda concurrency limit of 10 was throttled 2,155 times. [Every execution succeeded](docs/PROOF.md#run-7-2026-11-24-a-finding-burst-through-lambda-throttling), with one ledger item per finding.
- **7.9 seconds** from a delivered approval to the finished remediation in a member account ([case study](docs/CASE-STUDY.md#operating-numbers)).
- **An approver role with one permission** approved a request and [could do nothing else that was tried](docs/PROOF.md#run-10-2026-12-23-the-scoped-approver-the-post-run-9-fixes-event-size-and-cost).
- **372 Python tests and 33 `terraform test` runs** passed for 2.3.0, with AWS mocked ([release evidence](RELEASE_CHECKLIST.md)).

## Good to know

- **Cost:** about [$2.70 a month fixed](docs/PROOF.md#cost), plus about $0.00025 per dry-run finding and $0.0063 per automatic S3 fix, at `us-east-1` list prices. Logs, storage, KMS and DynamoDB requests, and Security Hub itself are extra.
- **One region per deployment.** Findings from other regions are recorded as blocked. Deploy once per region you want covered.
- **Findings can be imported by hand.** Anyone allowed `securityhub:BatchImportFindings` can create one. Keep the `product` filter on every acting rule for an AWS detector, so a self-imported finding can't match it.
- **Wiz is untested with a real tenant.** The live run used made-up payloads.
- **GovCloud:** the Wiz webhook and [Patch now](docs/OPERATIONS.md#patch-now) have not run there, and the Lambda functions don't set FIPS endpoints.
- **Redeploying within seven days** of a destroy fails on a reserved secret name, unless you use another `name_prefix`.

Open items and accepted risks are in the [release checklist](RELEASE_CHECKLIST.md). Design limits are in [Architecture](docs/ARCHITECTURE.md#deliberate-limits).

## Documentation

- [Policy registry](docs/POLICY_REGISTRY.md) and [playbooks](docs/PLAYBOOKS.md)
- [Operations](docs/OPERATIONS.md): approve or deny, recover failures, patch now, upgrade
- [Org mode](docs/ORG_MODE.md) for multiple accounts
- [Architecture](docs/ARCHITECTURE.md) and [evidence format](docs/EVIDENCE_SCHEMA.md)
- Wiz: [webhook bridge](terraform/modules/wiz-finding-bridge/README.md) and [response action](scripts/wiz-response-action/README.md)
- [Live proof](docs/PROOF.md) and [case study](docs/CASE-STUDY.md)
- What's new in 2.3.0: Windows patching, Wiz findings that act on real resources, and a GovCloud live test. Read the [upgrade notes](docs/OPERATIONS.md#upgrade-to-230) and the [changelog](CHANGELOG.md).

Contributing: open an issue or pull request, and run [the checks](docs/OPERATIONS.md#verification) first. Security: [report privately](SECURITY.md). License: [MIT](LICENSE).
