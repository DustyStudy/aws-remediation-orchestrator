# Policy registry

The policy registry is a DynamoDB table (`policy_registry_table_name`
output) that decides what happens to a Security Hub finding. Terraform
seeds it from `var.policy_registry_seed` (see
`terraform.tfvars.example`); you can also add or edit items directly in
the table for a break-glass change without a `terraform apply`.

## Item schema

| Field | Type | Meaning |
|---|---|---|
| `match_id` | string (key) | Unique id for the rule. `default` is required - it's the fallback applied when nothing else matches. |
| `match_field` | `"type_prefix"` \| `"generator_id"` \| `"vulnerability_id"` | Which normalized finding field to match against. `vulnerability_id` is the finding's first `Vulnerabilities[].Id`, such as a CVE from Amazon Inspector. |
| `match_value` | string | Prefix to match, or the exact id for `vulnerability_id`. `""` on the `default` item (never actually matched against - see below). |
| `mode` | `"auto"` \| `"approval_required"` \| `"dry_run"` \| `"ignore"` | What happens on a match. Terraform rejects any other value in `policy_registry_seed`. |
| `action_document` | string | SSM Automation document name. Required for `auto`/`approval_required`. |
| `action_document_owner` | `"self"` \| `"external"` | Informational - documents which deployment owns the document. |
| `nist_controls` | list of string | NIST 800-53 control IDs this remediation addresses, carried into the audit ledger and evidence export. |
| `max_actions_per_hour` | number | Rate limit for this policy specifically (see `check_guardrails`). |
| `severity_threshold` | string or null | Minimum ASFF severity label (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) to act on. Below it, the finding is treated as `ignore`. |
| `resource_type` | string | Optional. ASFF resource type (for example `AwsEc2Instance`) the finding's first resource must have. `""` matches any. Inspector reports one CVE on instances, ECR images and Lambda functions alike, and a playbook usually handles only one of them. |
| `product` | string | Optional. The product that imported the finding, as `<company>/<product>` from its `ProductArn`: `aws/guardduty`, `aws/inspector`, `aws/securityhub` (control findings). `""` matches any. Security Hub sets the `ProductArn` from the importing integration, and a caller of `BatchImportFindings` gets `<account>/default`, so a rule with `product` can't be triggered by a self-imported finding. Recommended on every `auto` and `approval_required` rule for an AWS detector. |
| `description` | string | Human-readable explanation, shown nowhere except the table itself - keep it useful for the next person editing this rule. |

## Matching

`lookup_policy` scans the full table (see
`terraform/lambda/lookup_policy/handler.py`) and picks the item whose
`match_value` is the longest prefix match against the finding's
`match_field` (an exact match for `vulnerability_id`, since
`CVE-2026-1096` is a prefix of `CVE-2026-109618`), skipping items whose
`resource_type` or `product` differs from the finding's. On equal length, a
rule with a `resource_type` beats one without, then one with a `product`,
then the lower `match_id` wins. Length
is compared across fields, so a type prefix longer than a CVE id beats
a `vulnerability_id` rule for the same finding. The `default` item is excluded from that comparison and
used only as a fallback, so it's safe to leave its `match_value` empty -
it will never accidentally "win" a match against a real rule.

**Finding an accurate match value.** Security Hub's exact `Types` and
`GeneratorId` strings for a given finding depend on which product
produced it (GuardDuty, Config, a specific control) and aren't fully
predictable without live findings. Before relying on a new rule, confirm
the real value:

```bash
aws securityhub get-findings --max-results 5 \
  --filters '{"GeneratorId":[{"Value":"<substring>","Comparison":"CONTAINS"}]}'
```

This is why the seeded `default` policy is `dry_run`, not `auto` or
`ignore`: an unrecognized or mismatched finding gets logged to the
ledger for review, never silently dropped or silently acted on.

## Example: Wiz CVE findings

With `modules/wiz-finding-bridge` set up to carry the CVE
(`vulnerability_id_field_path`) and the EC2 instance
(`resource_id_field_path`, plus the region and account paths when Wiz sends
a bare `i-...` id), a Wiz finding can drive the same patch playbook as the
Inspector rule `inspector-iis-cve-2026-105519`. It needs the
`PatchWindowsInstance` playbook from the "Patch now" change.

```hcl
wiz-iis-cve-2026-105519 = {
  match_field           = "vulnerability_id"
  match_value           = "CVE-2026-105519"
  product               = "<bridge account id>/default"
  resource_type         = "AwsEc2Instance"
  mode                  = "approval_required"
  action_document       = "remediation-orchestrator-PatchWindowsInstance"
  action_document_owner = "self"
  nist_controls         = ["SI-2", "RA-5"]
  max_actions_per_hour  = 10
  severity_threshold    = "HIGH"
  description           = "Patches an instance Wiz reports as vulnerable to the IIS RCE CVE-2026-105519."
}
```

`product` keeps Inspector findings for the same CVE on their own rule. The
bridge imports through `BatchImportFindings`, so anyone in that account
allowed to call it can also import a finding this rule matches; keep it at
`approval_required` unless that permission is locked down. In org mode the
playbook runs in the instance's account (see `docs/ORG_MODE.md`), so this
also lets that permission request patching of member instances. For such a
rerouted finding `lookup_policy` turns `auto` into `approval_required`
anyway (the ledger records `mode_forced_by = "rerouted_finding"`);
`dry_run` and `ignore` are unchanged.

## Example: Wiz response action

`scripts/wiz-response-action` imports a finding with `generator_id`
`wiz/action/handoff` in the account that owns the resource. Match on that
and the resource type:

```hcl
wiz-handoff-security-group = {
  match_field           = "generator_id"
  match_value           = "wiz/action/handoff"
  resource_type         = "AwsEc2SecurityGroup"
  mode                  = "approval_required"
  action_document       = "remediation-orchestrator-RevokeOpenSshRdpIngress"
  action_document_owner = "self"
  nist_controls         = ["SC-7", "AC-4"]
  max_actions_per_hour  = 10
  severity_threshold    = "HIGH"
  description           = "Revokes internet-wide ingress on a security group handed off by the Wiz response action."
}
```

`product` can't pin this rule across member accounts: the finding's product
is `<member account>/default`, a different value in each account. Without
it, anyone allowed `securityhub:BatchImportFindings` in an onboarded account
can import a finding this rule matches, and the finding is not rerouted, so
nothing forces approval. When the webhook bridge is also enabled, anyone
holding its URL can do the same: the bridge builds the generator id from
the payload title, so a title of `action/handoff` gives
`wiz/action/handoff`. Keep the rule at `approval_required`. The action
always sends severity `HIGH`, so a `CRITICAL` threshold ignores it.

A broad `wiz/` rule for the webhook bridge also matches a handoff finding
whenever no `wiz/action/<name>` rule exists for that resource type, and
applies its own mode and playbook. Pin the bridge rule with
`product = "<hub account>/default"` (a handoff run in the hub account
still matches it), or add a `generator_id` rule on `wiz/action/` with mode
`ignore` as a catch-all.

## Modes

- **`ignore`** - recorded in the ledger as `skipped`, nothing else happens.
- **`dry_run`** - recorded as `dry_run` with the policy/guardrail context
  that *would* have applied. No AWS API call is made against the
  resource. Good default while validating a new rule's match values.
- **`approval_required`** - an SNS notification with signed approve/deny
  links is sent; the state machine waits (up to
  `var.approval_timeout_seconds`, default 24h) for a response before
  recording `denied` (on explicit deny or on timeout) or proceeding to
  execution.
- **`auto`** - runs immediately, no human in the loop. Reserve for
  playbooks that are safe to run unattended - idempotent, and unable to
  make the situation worse if the finding turns out to be a false
  positive (re-blocking public S3 access is a good example; deactivating
  someone's access keys is not, hence that playbook's default is
  `approval_required`).

## Pointing a policy at a playbook this repo doesn't own

Set `action_document` to the full document name and add its ARN to
`var.external_ssm_document_arns` - that's what grants
`execute_remediation`'s IAM role permission to start it. Each entry must
be a full SSM document ARN
(`arn:<partition>:ssm:<region>:<account>:document/<name>`); wildcards
are rejected.

**Trust model.** An external document runs with this deployment's
privileges: `execute_remediation` can pass any of the seven playbook
automation roles to SSM, so whoever can edit the document decides what
runs with them. List only documents you control. External documents run
for findings from the hub account only; in org mode the member execution
role may start only this deployment's own `<prefix>-*` documents, so a
member account's finding routed to an external document fails (see
[ORG_MODE.md](ORG_MODE.md#limits)).

For example, to route a finding to a document another team already
maintains:

```hcl
external_ssm_document_arns = [
  "arn:aws:ssm:us-east-1:123456789012:document/platform-team-RotateTlsCertificate",
]

policy_registry_seed = {
  # ... default and the other seeded policies ...

  expiring-certificate = {
    match_field           = "generator_id"
    match_value           = "security-control/ACM.1"
    mode                  = "approval_required"
    action_document       = "platform-team-RotateTlsCertificate"
    action_document_owner = "external"
    nist_controls         = ["SC-12"]
    max_actions_per_hour  = 5
    severity_threshold    = "MEDIUM"
    description           = "Dispatches to the platform team's certificate rotation document instead of duplicating it here."
  }
}
```

`execute_remediation`'s parameter mapping
(`terraform/lambda/execute_remediation/handler.py`, `_document_parameters`)
passes `ResourceArn` and `FindingId` to every document (plus
`AccountId` for `S3PublicAccessRemediation`, which passes it to S3 as
`ExpectedBucketOwner`; `AccountId` and `UserName` for
`DisableCompromisedCredentials`; and `AccountId` plus `RoleName` for
`RevokeRoleSessions`). The documents this repo
ships give every other parameter a default. An external document with a
different parameter contract needs its own branch added there.
