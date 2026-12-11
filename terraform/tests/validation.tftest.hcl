mock_provider "aws" {
  mock_resource "aws_cloudwatch_event_rule" { defaults = { arn = "arn:aws:events:us-east-1:123456789012:rule/test" } }
  mock_resource "aws_apigatewayv2_api" { defaults = { execution_arn = "arn:aws:execute-api:us-east-1:123456789012:test" } }
  mock_resource "aws_sqs_queue" { defaults = { arn = "arn:aws:sqs:us-east-1:123456789012:test" } }
  mock_resource "aws_kms_key" { defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111" } }
  mock_resource "aws_iam_role" { defaults = { arn = "arn:aws:iam::123456789012:role/test" } }
  mock_resource "aws_lambda_layer_version" { defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:layer:test:1" } }
  mock_resource "aws_lambda_function" { defaults = { arn = "arn:aws:lambda:us-east-1:123456789012:function:test", invoke_arn = "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:123456789012:function:test/invocations" } }
  mock_resource "aws_cloudwatch_log_group" { defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:test" } }
  mock_resource "aws_sns_topic" { defaults = { arn = "arn:aws:sns:us-east-1:123456789012:test" } }
  mock_resource "aws_sfn_state_machine" { defaults = { arn = "arn:aws:states:us-east-1:123456789012:stateMachine:test" } }
  mock_resource "aws_secretsmanager_secret" { defaults = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:test-abcdef" } }
  mock_resource "aws_ssm_document" { defaults = { arn = "arn:aws:ssm:us-east-1:123456789012:document/test" } }
  mock_resource "aws_s3_bucket" { defaults = { arn = "arn:aws:s3:::test-evidence", id = "test-evidence" } }
  mock_data "aws_partition" { defaults = { partition = "aws", dns_suffix = "amazonaws.com" } }
  mock_data "aws_region" { defaults = { region = "us-east-1", name = "us-east-1" } }
  mock_data "aws_caller_identity" { defaults = { account_id = "123456789012" } }
}
mock_provider "archive" {}
mock_provider "random" {}

variables {
  policy_registry_seed = {
    default = { match_field = "type_prefix", match_value = "", mode = "dry_run", description = "Test default" }
  }
}

run "external_document_arn_accepts_any_partition" {
  command = plan
  variables {
    external_ssm_document_arns = [
      "arn:aws:ssm:us-east-1:123456789012:document/platform-team-RotateTlsCertificate",
      "arn:aws-us-gov:ssm:us-gov-west-1:123456789012:document/Team.Doc_1",
    ]
  }
}

run "external_document_arn_accepts_amazon_owned_documents" {
  command = plan
  variables {
    external_ssm_document_arns = [
      "arn:aws:ssm:us-east-1::document/AWS-DisablePublicAccessForSecurityGroup",
      "arn:aws-us-gov:ssm:us-gov-west-1::document/AWSConfigRemediation-RemoveVPCDefaultSecurityGroupRules",
    ]
  }
}

run "external_document_arn_rejects_amazon_owned_wildcards" {
  command = plan
  variables {
    external_ssm_document_arns = ["arn:aws:ssm:us-east-1::document/AWS-*"]
  }
  expect_failures = [var.external_ssm_document_arns]
}

run "external_document_arn_rejects_wildcards" {
  command = plan
  variables {
    external_ssm_document_arns = ["arn:aws:ssm:us-east-1:123456789012:document/*"]
  }
  expect_failures = [var.external_ssm_document_arns]
}

run "external_document_arn_rejects_bare_wildcard" {
  command = plan
  variables {
    external_ssm_document_arns = ["*"]
  }
  expect_failures = [var.external_ssm_document_arns]
}

run "external_document_arn_rejects_other_services" {
  command = plan
  variables {
    external_ssm_document_arns = ["arn:aws:ssm:us-east-1:123456789012:parameter/doc"]
  }
  expect_failures = [var.external_ssm_document_arns]
}

run "policy_mode_must_be_known" {
  command = plan
  variables {
    policy_registry_seed = {
      default = { match_field = "type_prefix", match_value = "", mode = "automatic", description = "Typo" }
    }
  }
  expect_failures = [var.policy_registry_seed]
}

run "name_prefix_rejects_uppercase" {
  command = plan
  variables {
    name_prefix = "Remediation"
  }
  expect_failures = [var.name_prefix]
}

run "name_prefix_accepts_25_characters_in_us_east_1" {
  # A working 2.1.1 deployment: the access-logs bucket name is 60 characters.
  command = plan
  variables {
    name_prefix = "remediation-orchestrator1"
  }
}

run "name_prefix_rejects_over_32_characters" {
  # 33 + "-revoke-sessions-automation-role" would exceed IAM's 64-character role name.
  command = plan
  variables {
    name_prefix = "remediation-orchestrator-12345678"
  }
  expect_failures = [var.name_prefix]
}

run "evidence_period_must_divide_or_be_whole_days" {
  command = plan
  variables {
    evidence_lookback_hours = 25
  }
  expect_failures = [var.evidence_lookback_hours]
}

run "evidence_period_accepts_divisors_and_whole_days" {
  command = plan
  variables {
    evidence_lookback_hours = 6
  }
}

run "evidence_period_accepts_whole_days" {
  command = plan
  variables {
    evidence_lookback_hours = 48
  }
}

run "name_prefix_must_fit_the_bucket_name_in_long_regions" {
  command = plan
  override_data {
    target = data.aws_region.current
    values = { region = "ap-southeast-1", name = "ap-southeast-1" }
  }
  expect_failures = [aws_s3_bucket.access_logs]
}

run "buckets_deny_insecure_transport_and_org_mode_names_exact_roles" {
  command = apply
  variables {
    org_member_account_ids = ["210987654321"]
  }
  assert {
    condition = alltrue([
      for policy in [aws_s3_bucket_policy.evidence.policy, aws_s3_bucket_policy.access_logs.policy] :
      anytrue([
        for s in jsondecode(policy).Statement :
        s.Effect == "Deny" && s.Action == "s3:*" && s.Condition.Bool["aws:SecureTransport"] == "false" && length(s.Resource) == 2
      ])
    ])
    error_message = "Both buckets must deny requests that do not use TLS."
  }
  assert {
    condition = sort(one([for s in jsondecode(aws_sns_topic_policy.notifications.policy).Statement : s if s.Sid == "AllowMemberPlaybookPublish"]).Condition.ArnLike["aws:PrincipalArn"]) == sort([
      for role in ["s3", "credentials", "sg", "isolation", "stale-keys", "revoke-sessions", "patch"] :
      "arn:aws:iam::*:role/remediation-orchestrator-${role}-automation-role"
    ])
    error_message = "Member publish rights must name exactly the seven automation roles, not a role-name pattern."
  }
  assert {
    condition = sort(one([for s in jsondecode(aws_kms_key.data.policy).Statement : s if s.Sid == "AllowMemberPlaybookNotify"]).Condition.ArnLike["aws:PrincipalArn"]) == sort([
      for role in ["s3", "credentials", "sg", "isolation", "stale-keys", "revoke-sessions", "patch"] :
      "arn:aws:iam::*:role/remediation-orchestrator-${role}-automation-role"
    ])
    error_message = "The data key must allow exactly the seven member automation roles."
  }
}

run "s3_public_access_document_passes_the_bucket_owner_to_its_script" {
  command = apply
  assert {
    condition = anytrue([
      for step in yamldecode(aws_ssm_document.s3_public_access_remediation.content).mainSteps :
      step.name == "PutPublicAccessBlock"
      && step.action == "aws:executeScript"
      && step.inputs.Script == file("${path.module}/ssm-documents/scripts/put_public_access_block.py")
      && step.inputs.InputPayload.AccountId == "{{ AccountId }}"
    ])
    error_message = "PutPublicAccessBlock must run put_public_access_block.py with AccountId in its InputPayload."
  }
}

run "patch_windows_document_asserts_then_branches_on_kb_ids" {
  command = apply
  assert {
    condition = [
      for step in yamldecode(aws_ssm_document.patch_windows_instance.content).mainSteps : step.name
    ] == ["AssertSsmOnline", "AssertWindows", "ChooseInstallPath", "InstallKbs", "InstallKbsNoReboot", "RunPatchBaseline", "NotifyStep"]
    error_message = "PatchWindowsInstance must check the node before it branches to an install step."
  }
  assert {
    condition = alltrue([
      for step in yamldecode(aws_ssm_document.patch_windows_instance.content).mainSteps :
      step.name != "ChooseInstallPath" || (
        step.inputs.Default == "RunPatchBaseline"
        && [for c in step.inputs.Choices : c.NextStep] == ["InstallKbsNoReboot", "InstallKbs"]
      )
    ])
    error_message = "Named KBs must install directly; only an empty KbIds may fall through to the patch baseline."
  }
  assert {
    condition = { for step in yamldecode(aws_ssm_document.patch_windows_instance.content).mainSteps :
      step.name => [step.inputs.DocumentName, try(step.inputs.Parameters.AllowReboot, step.inputs.Parameters.RebootOption)]
      if step.action == "aws:runCommand"
      } == {
      InstallKbs         = ["AWS-InstallWindowsUpdates", "True"]
      InstallKbsNoReboot = ["AWS-InstallWindowsUpdates", "False"]
      RunPatchBaseline   = ["AWS-RunPatchBaseline", "{{ RebootOption }}"]
    }
    error_message = "Each install step must run the right AWS document with the right reboot setting."
  }
}
