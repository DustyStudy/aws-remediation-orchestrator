# Wiz response action: send to the remediation orchestrator

`send_to_orchestrator.py` is a Wiz custom response action for Wiz Remediation
and Response. Outpost Lite runs it with a role in the account that owns the
resource. It imports one ASFF finding into that account's Security Hub and stops. The
orchestrator then does what it does for any finding: policy match,
guardrails, approval, playbook, ledger.

**Not yet run in a real Wiz tenant.** Wiz's documentation needs a login, so
the action format here comes from public material only:
[jtb75-org/gp-policies](https://github.com/jtb75-org/gp-policies) (custom
actions and their Terraform) and Wiz's
[announcement](https://www.wiz.io/blog/wiz-cloud-remediation-and-response-generally-available).
Try it on one test resource first.

## Which Wiz intake to use

| Option | Use it when |
|---|---|
| Wiz's native Security Hub integration | Your tenant has it and you want every issue in Security Hub. Nothing to run. |
| [`modules/wiz-finding-bridge`](../../terraform/modules/wiz-finding-bridge/README.md) (webhook) | You want every issue an Automation Rule sends, with its severity and CVE. Imports as the hub account. |
| This action | You want Wiz to start a remediation on one resource, by rule or by hand, and this orchestrator to do it with its approval and ledger. Imports in the resource's own account. |

## Prerequisites

- Wiz Remediation and Response with Outpost Lite deployed.
- Security Hub enabled in the orchestrator's region in every target account.
- Org mode ([`docs/ORG_MODE.md`](../../docs/ORG_MODE.md)) when targets are
  member accounts: each one in `org_member_account_ids` with the playbook
  roles applied, and the orchestrator in the Security Hub delegated
  administrator account, which receives the members' findings.
- The region the orchestrator is deployed in. The Outpost must reach the
  Security Hub and STS endpoints of that region.

## Setup

1. Set `ORCHESTRATOR_REGION` at the top of the script. Empty fails every
   run. Leave `ACTION_NAME = "handoff"` unless you need a second action (see
   [Policies](#policies)).
2. Upload the file as a custom response action for AWS with one permission,
   `securityhub:BatchImportFindings`, and not revertible. Wiz's role module
   creates a remediation role for the action in each target account with
   that permission.
3. Set the action's targets: the Wiz rules whose resources it may be run on.
4. Add a policy for it (below) and run it on a test resource.

With Wiz's Terraform provider it would look like this. **Unvalidated here:**
the provider's registry needs Wiz access, so the resource and attribute
names are taken from the public repository above.

```hcl
resource "wiz_file_upload" "send_to_orchestrator" {
  filename = "send_to_orchestrator.py"
  content  = file("${path.module}/send_to_orchestrator.py")
}

resource "wiz_response_action_catalog_item" "send_to_orchestrator" {
  name                       = "Send to remediation orchestrator"
  description                = "Hands the resource to the remediation orchestrator through Security Hub. Success means handed off, not fixed."
  cloud_platform             = "AWS"
  cloud_provider_permissions = ["securityhub:BatchImportFindings"]
  file_upload                = wiz_file_upload.send_to_orchestrator.id

  targets {
    cloud_configuration_rule = ["<wiz rule id>"]
  }
}
```

## Supported resources

The action reads the resource's ARN (`providerUniqueId`) and accepts only
these. Anything else fails the run. Public examples show only the S3 form.
The EC2 and IAM forms, and that `region` is the bucket's own region, are
assumed. If Wiz sends something else, the run fails with "Unsupported
resource" or a region error that names what Wiz sent.

| Resource | ASFF type | Playbook a policy can point at |
|---|---|---|
| S3 bucket | `AwsS3Bucket` | `S3PublicAccessRemediation` |
| EC2 security group | `AwsEc2SecurityGroup` | `RevokeOpenSshRdpIngress` |
| EC2 instance | `AwsEc2Instance` | `IsolateCompromisedInstance` or `PatchWindowsInstance` |
| IAM user | `AwsIamUser` | `DeactivateStaleAccessKeys` |

`RevokeRoleSessions` and `DisableCompromisedCredentials` are out of scope:
they need the `AwsIamAccessKey` details a GuardDuty finding carries.

## The finding

| Field | Value |
|---|---|
| `Id` | `wiz/action/<ACTION_NAME>/<random uuid>`, new on every run |
| `GeneratorId` | `wiz/action/<ACTION_NAME>` |
| `ProductArn` | the target account's default product, `product/<account>/default` |
| `AwsAccountId` | the target account |
| `Severity` | `HIGH`, always |
| `Resources[0]` | the type above and the ARN |

## Policies

Match on `generator_id` and `resource_type`. Add these to
`policy_registry_seed`:

```hcl
wiz-handoff-s3-bucket = {
  match_field           = "generator_id"
  match_value           = "wiz/action/handoff"
  resource_type         = "AwsS3Bucket"
  mode                  = "approval_required"
  action_document       = "remediation-orchestrator-S3PublicAccessRemediation"
  action_document_owner = "self"
  nist_controls         = ["AC-3", "SC-28"]
  max_actions_per_hour  = 10
  severity_threshold    = "HIGH"
  description           = "Blocks public access on a bucket handed off by the Wiz response action."
}
```

One action name gives one playbook per resource type. To offer both isolate
and patch for instances, upload a second copy with `ACTION_NAME = "patch"`
and match `wiz/action/patch`. More examples are in
`terraform/terraform.tfvars.example` and
[`docs/POLICY_REGISTRY.md`](../../docs/POLICY_REGISTRY.md).

## Test it without Wiz

[`examples/org-mode/live_test_wiz_action.py`](../../examples/org-mode/live_test_wiz_action.py)
runs this file as it is against your own deployment, with a small stand-in
for the `wiz` package, and checks the ledger and the resources afterwards.
Not yet run: no result is recorded in `docs/PROOF.md`.

```sh
cd examples/org-mode
python live_test_wiz_action.py setup   --hub <profile> --member-a <profile>
python live_test_wiz_action.py send    --hub <profile> --member-a <profile>
python live_test_wiz_action.py collect --hub <profile> --member-a <profile>
python live_test_wiz_action.py cleanup --hub <profile> --member-a <profile>
```

You need:

- An applied [`examples/org-mode`](../../examples/org-mode) deployment, with
  the default `open_ingress_revoke_ports`. `--region` is its region
  (default `us-east-1`).
- A profile for the hub account and one for a member account in
  `member_account_ids`, each able to create and delete the resources below.
- If your SCPs deny IAM users in member accounts, add
  `--management <profile>` to `setup` and `cleanup`. A service-managed
  StackSet from the management account then creates and deletes the user.
- `boto3` and Terraform on the path (the script reads `terraform output`).

It creates and deletes real resources, at a small cost: three S3 buckets, a
security group attached to nothing, an IAM user without keys, an IAM role in
each account whose only permission is `securityhub:BatchImportFindings`, and
four policy items that match only `wiz/action/live-test`. Three of those are
`auto`, so run `cleanup` when you are done; it is safe to run again after a
failure.

`collect` prints PASS or FAIL per check, exits non-zero on a failure and
writes `live-test-wiz-action-evidence.json` with account IDs masked.

It does not prove what a real Wiz tenant passes: the context, its arguments
(`providerUniqueId`, `region`), the logger and the session Outpost Lite
gives the action are made up from public examples.

## Limits

- **One region.** A resource outside `ORCHESTRATOR_REGION` fails the run
  (IAM users are global and always accepted). The orchestrator reads the
  `do-not-remediate` tag in its own region only.
- **One owner per Wiz rule.** Don't also enable Wiz's own fix action for a
  rule this action targets.
- **Success means handed off.** Wiz shows success once the finding is
  imported. The outcome (approved, denied, blocked, executed, failed) is in
  the orchestrator's ledger and notifications. There is no revert.
- **Severity is always `HIGH`.** Wiz passes none in any documented field. A
  policy with `severity_threshold = "CRITICAL"` ignores these findings.
- **Keep `approval_required`.** Anyone allowed
  `securityhub:BatchImportFindings` in an onboarded account can import the
  same finding by hand. So can anyone holding the webhook bridge's URL,
  when the bridge is enabled: it builds the generator id from the payload
  title. The `product` pin doesn't help here (see
  `docs/POLICY_REGISTRY.md`).
- **A broad `wiz/` rule also matches.** A webhook bridge rule on `wiz/`
  takes a handoff finding whenever no `wiz/action/<name>` rule exists for
  that resource type, with that rule's mode. Pin the bridge rule with
  `product = "<hub account>/default"` (handoffs run in the hub account
  still match it) or add a `wiz/action/` rule with mode `ignore`.
- **GovCloud is unconfirmed.** The script works in any partition, but Wiz's
  public role module hardcodes the `aws` partition.
- **Wiz retries are unknown.** Each run imports a new finding, so a retried
  run asks for the remediation again.
