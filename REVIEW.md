# Review rules

For Claude Code Review and `/code-review` on this repo. The orchestrator changes live AWS
resources on its own (`auto` policies) or after one click (`approval_required`), across
member accounts in org mode and in both the `aws` and `aws-us-gov` partitions. The worst
failure here is a remediation that changes or deletes the wrong resource.

## Important

Mark a finding **Important** only when it would act on the wrong thing, act with more
power than it needs, or break in GovCloud:

- A remediation that can change or delete the wrong resource: an SSM document in
  `terraform/ssm-documents/`, a Lambda in `terraform/lambda/`, policy matching in
  `remediation_common` or the Wiz bridge that picks a resource, account, region or
  principal the finding did not name, skips a guardrail (`do-not-remediate` tag, circuit
  breaker, rate limit, onboarded account, served region, `ExpectedBucketOwner`), lets a
  finding someone can import or retype (`BatchImportFindings`, `BatchUpdateFindings`)
  reach an `auto` rule, or runs after an approval that was not verified.
- IAM wider than the remediation needs: a `Resource = "*"` or wildcard action that a
  specific ARN would cover, a trust policy without `aws:SourceAccount`/`aws:SourceArn`
  or a pinned OIDC subject, a role that can pass or assume more roles than its playbook
  uses, or a KMS key policy or grant broader than its log groups and services.
- A hardcoded `arn:aws:` (or `amazonaws.com` where the DNS suffix applies) in Terraform
  instead of `data.aws_partition.current.partition`, or Python that builds an ARN or
  checks a partition without handling `aws-us-gov`.
- Anything else that breaks in GovCloud: a service, API, condition key or managed policy
  that `us-gov-west-1`/`us-gov-east-1` don't offer, a FIPS endpoint not used where the
  repo sets one, or a region list that assumes the commercial partition.
- A workflow change that weakens hardening: an action not pinned to a SHA, wider
  `permissions`, `persist-credentials` not false, a harden-runner step removed, static
  AWS keys instead of OIDC, an `if:` on or a rename of a required job
  (`Python (pytest, ruff, compileall)`, `Terraform (fmt, validate, tflint, Checkov)`),
  or untrusted PR input in a `run:` line.

What broke before: the S3 playbook skipped the `do-not-remediate` check on Wiz findings
and passed `ExpectedBucketOwner` to a document that only shared its suffix (2.2.0);
`BatchUpdateFindings` could retype a genuine finding to match an `auto` rule (2.2.0);
findings from other accounts and regions could change a same-named resource in the hub
(2.2.0); the stale-key playbook accepted an ARN with an empty partition (2.2.0);
`DisableCompromisedCredentials` read the user name from the wrong resource (1.1.0);
`execute_remediation` was allowed on `automation-definition/` ARNs SSM never checks, so
no playbook could start (1.2.0).

## Evidence

Every finding names the file and line. A finding about an AWS API, condition key,
GovCloud availability or IAM evaluation links the AWS documentation that shows it. A
finding about the wrong resource gives the finding input that triggers it. No evidence,
no finding.

## Skip

- `requirements-dev.txt` hashes and `terraform/.terraform.lock.hcl` (generated locks).
- `docs/proof/*.json` (recorded run output).
- Anything `scripts/check.sh` or CI already checks: compileall, ruff, pytest,
  `terraform fmt`, `validate` and `test`, TFLint, Checkov, Trivy, Gitleaks, CodeQL.
- Wording and style preferences in prose that is factually right.

## Nits

Report at most 5 nits per review, and none once the PR has had a review/fix round. Never
block a merge on a nit.
