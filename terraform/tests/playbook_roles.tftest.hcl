# modules/playbook-roles as applied in a member account (var.hub set).

mock_provider "aws" {
  mock_data "aws_partition" { defaults = { partition = "aws", dns_suffix = "amazonaws.com" } }
  mock_data "aws_region" { defaults = { region = "us-east-1", name = "us-east-1" } }
  mock_data "aws_caller_identity" { defaults = { account_id = "222222222222" } }
}

variables {
  notification_topic_arn = "arn:aws:sns:us-east-1:111111111111:remediation-orchestrator-notifications"
  data_key_arn           = "arn:aws:kms:us-east-1:111111111111:key/11111111-1111-1111-1111-111111111111"
}

run "member_roles_without_patch_now_keep_the_execution_trust" {
  command = apply
  module {
    source = "./modules/playbook-roles"
  }
  variables {
    hub = {
      execute_remediation_role_arn = "arn:aws:iam::111111111111:role/remediation-orchestrator-execute-remediation-role"
      check_guardrails_role_arn    = "arn:aws:iam::111111111111:role/remediation-orchestrator-check-guardrails-role"
    }
  }
  assert {
    condition     = length(aws_iam_role.member) == 2 && length(aws_iam_role_policy.member_patch_now) == 0
    error_message = "No patch-now role without patch_now_role_arn."
  }
  assert {
    condition     = jsondecode(aws_iam_role.member["execution"].assume_role_policy).Statement[0].Condition.ArnEquals["aws:PrincipalArn"] == "arn:aws:iam::111111111111:role/remediation-orchestrator-execute-remediation-role"
    error_message = "The member execution role must trust only execute_remediation."
  }
}

run "member_patch_now_role_is_trusted_only_by_the_patch_now_role" {
  command = apply
  module {
    source = "./modules/playbook-roles"
  }
  variables {
    hub = {
      execute_remediation_role_arn = "arn:aws:iam::111111111111:role/remediation-orchestrator-execute-remediation-role"
      check_guardrails_role_arn    = "arn:aws:iam::111111111111:role/remediation-orchestrator-check-guardrails-role"
      patch_now_role_arn           = "arn:aws:iam::111111111111:role/patch-now-gha"
    }
  }
  assert {
    condition     = aws_iam_role.member["patch-now"].name == "remediation-orchestrator-member-patch-now-role" && length(aws_iam_role_policy.member_patch_now) == 1
    error_message = "patch_now_role_arn must create the member patch-now role and its policy."
  }
  assert {
    condition     = jsondecode(aws_iam_role.member["patch-now"].assume_role_policy).Statement[0].Condition.ArnEquals["aws:PrincipalArn"] == "arn:aws:iam::111111111111:role/patch-now-gha"
    error_message = "The member patch-now role must trust only the patch-now role."
  }
  assert {
    condition     = jsondecode(aws_iam_role.member["execution"].assume_role_policy).Statement[0].Condition.ArnEquals["aws:PrincipalArn"] == "arn:aws:iam::111111111111:role/remediation-orchestrator-execute-remediation-role"
    error_message = "patch_now_role_arn must not change the member execution role's trust."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.member_patch_now[0].policy).Statement :
      s.Action != ["ssm:StartAutomationExecution"] || alltrue([for r in s.Resource : endswith(r, "PatchWindowsInstance") || endswith(r, "PatchWindowsInstance:*")])
    ])
    error_message = "The member patch-now role may start only PatchWindowsInstance."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.member_execution[0].policy).Statement :
      !contains(s.Action, "ssm:DescribeInstanceInformation")
    ])
    error_message = "The member execution role must not gain patch-now's node listing."
  }
}

run "automation_roles_trust_only_this_accounts_executions" {
  command = apply
  module {
    source = "./modules/playbook-roles"
  }
  assert {
    condition = alltrue([for role in [aws_iam_role.s3_automation, aws_iam_role.patch_automation, aws_iam_role.revoke_sessions_automation] :
      jsondecode(role.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "222222222222" &&
      jsondecode(role.assume_role_policy).Statement[0].Condition.ArnLike["aws:SourceArn"] == "arn:aws:ssm:*:222222222222:automation-execution/*"
    ])
    error_message = "Automation role trust must carry the confused-deputy conditions for this account."
  }
}
