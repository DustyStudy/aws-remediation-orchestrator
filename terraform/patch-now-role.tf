# The role .github/workflows/patch-now.yml assumes through GitHub OIDC
# (scripts/patch_now.py), created when var.patch_now_github_repository is
# set. Its trust accepts only jobs that run in the repository's patch-now
# environment, so the environment's protection rules (required reviewer,
# prevent self-review, main-only deployment branches; docs/OPERATIONS.md)
# gate every use of it: a workflow on another branch, or a job without the
# environment, gets a different OIDC subject and is refused.

locals {
  patch_now_role_enabled = var.patch_now_github_repository != null
  github_oidc_host       = "token.actions.githubusercontent.com"
  # "@" can't appear in a GitHub name, so the two subject forms can't collide.
  patch_now_repository = !local.patch_now_role_enabled ? null : join("/", [
    for part in [
      [var.patch_now_github_repository.owner, var.patch_now_github_repository.owner_id],
      [var.patch_now_github_repository.name, var.patch_now_github_repository.repository_id],
    ] : join("@", compact(part))
  ])
  # Built from the name, not read from the resource, so it is known at plan time:
  # modules/playbook-roles decides on it whether to create the member role.
  patch_now_role_arn = (
    var.patch_now_role_arn != null ? var.patch_now_role_arn :
    local.patch_now_role_enabled ? "${local.arn_prefix}:iam::${local.account_id}:role/${local.name_prefix}-patch-now-role" : null
  )
}

resource "aws_iam_role" "patch_now" {
  count = local.patch_now_role_enabled ? 1 : 0

  name = "${local.name_prefix}-patch-now-role"
  tags = local.common_tags

  # Needs the account's GitHub OIDC identity provider
  # (token.actions.githubusercontent.com) to exist already.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "${local.arn_prefix}:iam::${local.account_id}:oidc-provider/${local.github_oidc_host}" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.github_oidc_host}:aud" = "sts.amazonaws.com"
          "${local.github_oidc_host}:sub" = "repo:${local.patch_now_repository}:environment:patch-now"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "patch_now" {
  count = local.patch_now_role_enabled ? 1 : 0

  name = "${local.name_prefix}-patch-now-policy"
  role = aws_iam_role.patch_now[0].id

  # patch-now takes a regions input, so the SSM resources name any region of
  # this account; the document only exists where this module is applied.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = aws_ssm_parameter.pause.arn
      },
      {
        # The circuit breaker parameter and the ledger table are encrypted
        # with the data key.
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource = aws_kms_key.data.arn
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Query", "dynamodb:PutItem"]
        Resource = aws_dynamodb_table.remediation_ledger.arn
      },
      {
        # Listing nodes and reading their do-not-remediate tag. No
        # resource-level support.
        Effect   = "Allow"
        Action   = ["ssm:DescribeInstanceInformation", "ec2:DescribeInstances"]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = ["ssm:StartAutomationExecution"]
        Resource = [
          "${local.arn_prefix}:ssm:*:${local.account_id}:document/${local.name_prefix}-PatchWindowsInstance",
          "${local.arn_prefix}:ssm:*:${local.account_id}:automation-definition/${local.name_prefix}-PatchWindowsInstance:*",
        ]
      },
      {
        # The execution IDs don't exist beforehand; the statement above
        # limits which document can be started.
        Effect   = "Allow"
        Action   = ["ssm:StartAutomationExecution"]
        Resource = "${local.arn_prefix}:ssm:*:${local.account_id}:automation-execution/*"
      },
      {
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = module.playbook_roles.role_arns.patch_automation
        Condition = {
          StringEquals = { "iam:PassedToService" = "ssm.amazonaws.com" }
        }
      },
      {
        # Each member's role trusts this role alone (modules/playbook-roles).
        Effect   = "Allow"
        Action   = ["sts:AssumeRole"]
        Resource = "${local.arn_prefix}:iam::*:role/${local.name_prefix}-member-patch-now-role"
      },
    ]
  })
}
