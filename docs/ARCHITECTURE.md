# Architecture

```mermaid
flowchart TD
  SH[Security Hub event] --> N[Normalize every finding]
  N --> M[Inline Map: at most five active findings]
  M --> P[Policy lookup]
  P --> G[Guardrails]
  G --> D{Policy mode}
  D -->|approval_required| A[Signed review link]
  A --> I[IAM-authenticated POST]
  I --> C{Decision}
  C -->|approve| R{Recheck breaker and tag}
  R -->|allowed| X[SSM remediation]
  R -->|blocked| L
  C -->|deny or timeout| L[Decision ledger]
  D -->|auto| X
  D -->|dry_run or ignore| L
  G -->|blocked| L
  X --> L
  N -. rejected input .-> L
  P -. failure .-> L
  G -. failure .-> L
  L --> E[Scheduled evidence export]
  E --> S3[S3]
  M -. unhandled failure .-> CW[Independent CloudWatch alarms]
```

## Batch and failure handling

One EventBridge event starts one Standard workflow. Security Hub sends one
finding per event; an event holding several, such as a replay started by hand,
is processed the same way. The normalizer emits every
finding in order. Invalid findings and empty envelopes become synthetic rejected
records, so a malformed member does not silently discard a valid sibling.

The inline Map runs at most five findings concurrently, including findings
waiting for approval. Each finding follows the same policy, guardrail and
ledger paths. Policy lookup, guardrail evaluation and approval-request errors
are recorded as failed decisions. Playbook errors have their own failure path.

Every Lambda task retries throttling (`Lambda.TooManyRequestsException`) for
several minutes, with jittered exponential backoff, before a finding takes a
failure path. A detector burst starts one execution per finding, and an
account with a low concurrency quota throttles them; run 6 lost most of a
3,000-finding Inspector burst to three quick retries. A sustained burst longer
than the retry window still fails visibly, through the workflow alarms. A
burst that matches an acting policy (`auto` or `approval_required`) also counts
against that policy's rate limit and can trip the circuit breaker, by design.
Findings whose policy cannot act (`dry_run`, `ignore`, or a severity floor
that forces `ignore`) are not counted and never trip the breaker; their
`rate_limit` reason is `not_counted_non_acting_mode`. Raise the Lambda concurrency quota
where Inspector or another detector can produce thousands of findings at once.

Ledger calls retry with the state-entry timestamp as their stable record key.
This prevents one state's delivery retries from creating fresh rows. Notifications
can still be duplicated. Repeated events are separate executions; there is no
claim of exactly-once remediation across redeliveries.

A persistent ledger failure, normalization invocation failure, payload/history
limit, or other unhandled workflow error can prevent ledger coverage and stop
unfinished Map iterations. CloudWatch alarms on failed, timed-out and aborted
executions publish independently of the ledger Lambda. This is a recovery
signal, not a guarantee that every event always reaches the ledger.
An execution still running after `execution_timeout_seconds` (default: the
approval timeout plus two hours) is stopped, which raises the timed-out alarm.
See [operations and upgrades](OPERATIONS.md).

## Approval boundary

GET on a signed email link only displays the request. POST requires API Gateway
IAM authorization and the signature. Grant the designated operator role
`execute-api:Invoke` on the `approval_invoke_arn` output; an existing Identity
Center permission set can supply this permission.

The callback records the IAM session ARN supplied by API Gateway. It does not
accept an actor from a query parameter. The first decision and actor are
immutable. The same actor may retry that decision after a transient delivery
failure, but an opposing decision or different actor cannot replace it.

An approval does not bypass the guardrails. Before an approved playbook runs,
the circuit breaker and `do-not-remediate` tag are checked again, because
either can change while a request waits. The recheck does not count the
finding against the rate limit a second time. The recheck also looks up the
pending-approvals item named by the callback's `approval_id` and requires a
reserved `approve` decision by the same `decided_by`, for the same finding and
policy (and, once the item records it, the same execution). A task output sent
with a leaked task token alone is blocked as `approval_not_verified`. State
machine logs exclude execution data, so they never contain the task token.
A blocked recheck is recorded
as `blocked` with the approver as `decided_by`, and any recheck error is
recorded as `failed`; neither runs the playbook.

The email names the finding's `ProductArn` and `GeneratorId`. Anyone allowed
`securityhub:BatchImportFindings` can import a finding shaped like GuardDuty's,
so approvers should confirm the source before they approve.

Only an acknowledged Step Functions callback is marked consumed. Both approval
and denial return structured results to the waiting state, which branches on
the decision and carries the actor into the ledger. A closed token can mean
expiry or prior completion; the endpoint reports that ambiguity and directs the
operator to history instead of claiming success.

## Scope of a deployment

A deployment acts only on findings from its own region and, outside
[org mode](ORG_MODE.md), its own account. Security Hub aggregation can
deliver findings from other regions and accounts; the guardrails block those
as `region_not_served` and `account_not_onboarded` without counting them,
because the tag checks and playbooks would otherwise run against a same-named
resource in the wrong scope. Deploy the orchestrator per region (and use org
mode for member accounts) to remediate them.

The `do-not-remediate` tag is checked on the finding's resource and, for
credential findings, on the IAM user or role the playbook would change
(`principal_user_name` / `principal_role_name`), in the account that owns it.
A tag read error fails the guardrail step, which records the finding as
`failed` and runs nothing.

## Component responsibilities

| Component | Responsibility |
|---|---|
| `normalize_finding` | Validate and normalize a batch; preserve rejected outcomes |
| `lookup_policy` | Match the registry and apply the severity floor |
| `check_guardrails` | Circuit breaker, hourly limits, onboarding, region, resource and IAM principal exemptions, approval verification |
| `request_approval` / `approval_callback` | Request a decision, authenticate its submission and resume the waiting task |
| `execute_remediation` | Start and poll the SSM playbook |
| `record_ledger` | Persist the outcome and notify |
| `record_timeout` | After an execution times out, record each finding it left without a ledger item as `timed_out` |
| `export_evidence` | Export ledger entries to S3 |

## Deliberate limits

- Polling stays inside the execution Lambda because the supplied playbooks make
  short API sequences. Move long-running playbooks to a Step Functions
  Wait/Choice loop before exceeding the Lambda's polling deadline.
- Evidence export scans the small ledger. A date-bucketed index becomes useful
  when measured volume justifies it.
- Inline Maps share the Standard execution's history and payload limits.
  For substantially larger batches or many long approvals, use separately
  tracked child executions and measure concurrency before changing the design.
- IAM proves the session that submitted a decision. Correct role assignment,
  session-name attribution and offboarding remain the operator's responsibility.
- If a callback response is lost after AWS accepts it, history is the source
  of truth. Delivery retries do not guarantee an unambiguous HTTP success.
- Unit tests and mocked Terraform tests do not prove live encrypted alarm
  delivery, IAM authorization or cross-service availability. Live runs 4 to 6
  in [PROOF.md](PROOF.md) cover them for the IAM POST flow, batches and the
  aborted and failed alarms.

## Other deployments

The registry can select one of the seven owned playbooks or an explicitly
authorized external SSM document. [Org mode](ORG_MODE.md) dispatches to roles
in the finding's member account. The optional Wiz bridge imports ASFF into
Security Hub, entering the same batch pipeline.

## What's in the box

| Piece | What it does |
|---|---|
| **Policy registry** (DynamoDB) | Matches a finding's ASFF type, generator or CVE (and optionally its resource type and the product that raised it) against rules that set mode, target playbook, NIST 800-53 mapping, and rate limit. See [`docs/POLICY_REGISTRY.md`](POLICY_REGISTRY.md). |
| **Guardrails** | Org-wide circuit breaker (one SSM parameter), per-policy hourly rate limit on acting (`auto`, `approval_required`) policies with auto-trip on a detector storm, and a `do-not-remediate` tag denylist: resources through the Resource Groups Tagging API, IAM users and roles through IAM's own tags. A deployment acts only on findings from its own region and from its own or onboarded member accounts. |
| **Approval flow** | `approval_required` policies pause the state machine (`waitForTaskToken`) and email signed review links; decisions require an IAM-authenticated POST; a timeout with no response is treated as a deny. Before a playbook runs, the approval is checked against the decision the callback recorded for this execution, and the guardrails are checked again. |
| **Remediation execution** | Starts the policy's SSM Automation document and polls it to completion. |
| **Audit ledger** (DynamoDB) | One record per execution outcome - skipped, blocked, denied, dry-run, executed, failed, or timed out - with the guardrail result and NIST control mapping that produced it. |
| **Evidence export** (S3, scheduled) | Rolls the ledger up into [`grc-evidence-automation`](https://github.com/DustyStudy/grc-evidence-automation)-shaped JSON documents, one per fixed UTC period, under `remediation-orchestrator/periods/<period start>/` (since 2.2.0). See [`docs/EVIDENCE_SCHEMA.md`](EVIDENCE_SCHEMA.md). |
| **Seven owned playbooks** | See [Playbooks](PLAYBOOKS.md). |
| **Org mode (optional)** | `org_member_account_ids` turns one deployment in the Security Hub delegated administrator account into the orchestrator for the organization: a playbook runs in the member account that owns the resource, through roles created there by [`terraform/modules/playbook-roles`](../terraform/modules/playbook-roles). See [`docs/ORG_MODE.md`](ORG_MODE.md). |
| **Wiz intake (optional)** | `enable_wiz_finding_bridge = true` deploys a webhook endpoint that imports Wiz findings into Security Hub, so they enter the same pipeline. See [`terraform/modules/wiz-finding-bridge`](../terraform/modules/wiz-finding-bridge/README.md). |
| **Wiz response action (optional)** | A custom action for Wiz Remediation and Response (Outpost Lite) that hands one resource to this pipeline by importing a finding in the account that owns it. Not yet run in a real Wiz tenant. See [`scripts/wiz-response-action`](../scripts/wiz-response-action/README.md). |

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
├── scripts/check.sh             # the fast checks CI runs
├── scripts/decide.py            # approver CLI: IAM-signed approve/deny
├── scripts/patch_now.py         # org-wide emergency Windows patching (Patch now workflow)
├── scripts/wiz-response-action/ # optional Wiz custom response action: hand a resource to the orchestrator
├── tests/                       # pytest unit tests
└── docs/
    ├── ARCHITECTURE.md
    ├── CASE-STUDY.md
    ├── OPERATIONS.md
    ├── ORG_MODE.md
    ├── PLAYBOOKS.md
    ├── POLICY_REGISTRY.md
    ├── EVIDENCE_SCHEMA.md
    ├── PROOF.md
    └── proof/                   # evidence JSON from the live runs
```
