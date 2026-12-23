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

run "workflow_contract" {
  command = apply
  assert {
    condition     = jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemsPath == "$.findings" && jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.MaxConcurrency == 5
    error_message = "Every normalized finding must enter the bounded Map."
  }
  assert {
    condition = alltrue([
      for name in ["LookupPolicy", "CheckGuardrails", "RequestApproval"] :
      contains([for catcher in jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States[name].Catch : catcher.Next], "RecordPipelineFailed")
    ])
    error_message = "Policy, guardrail, and approval failures must have a ledger path."
  }
  assert {
    condition     = aws_apigatewayv2_route.submit_decision.authorization_type == "AWS_IAM" && aws_apigatewayv2_route.submit_decision.route_key == "POST /decision"
    error_message = "Only an IAM-authenticated POST may submit decisions."
  }
  assert {
    condition = alltrue([
      for name, state in jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States :
      state.Parameters["timestamp.$"] == "$$.State.EnteredTime" && length(state.Retry) > 0
      if startswith(name, "Record")
    ])
    error_message = "Ledger retries must preserve the event timestamp."
  }
  assert {
    condition     = jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.ApprovalDecision.Choices[1].Next == "SetDeniedByHuman"
    error_message = "A structured denial must never reach remediation."
  }
  assert {
    condition     = length(aws_cloudwatch_metric_alarm.execution_failed) == 3
    error_message = "Workflow failures, timeouts, and aborts need independent alarms."
  }
  assert {
    condition = (
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.SetDecidedByHumanApproved.Next == "RecheckGuardrails" &&
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.RecheckGuardrails.Parameters.recheck == true &&
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.RecheckGuardrails.Catch[0].Next == "RecordPipelineFailed" &&
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.RecheckChoice.Choices[0].BooleanEquals == true &&
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.RecheckChoice.Choices[0].Next == "ExecuteRemediation" &&
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.RecheckChoice.Default == "RecordBlockedAfterApproval"
    )
    error_message = "An approved remediation must pass the circuit breaker and denylist again, failing closed, before it runs."
  }
  assert {
    condition = length([
      for name, state in jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States :
      name if try(state.Next, "") == "ExecuteRemediation" || anytrue([for c in try(state.Choices, []) : c.Next == "ExecuteRemediation"])
    ]) == 2
    error_message = "Only the auto path and the post-approval recheck may lead to remediation."
  }
  assert {
    condition = alltrue(concat(
      [for state in [jsondecode(aws_sfn_state_machine.orchestrator.definition).States.NormalizeFinding] :
      state.Retry[0].ErrorEquals == ["Lambda.TooManyRequestsException"] && state.Retry[0].MaxAttempts >= 10],
      [for name, state in jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States :
        state.Retry[0].ErrorEquals == ["Lambda.TooManyRequestsException"] && state.Retry[0].MaxAttempts >= 10 && state.Retry[0].JitterStrategy == "FULL"
      if state.Type == "Task"]
    ))
    error_message = "Every Lambda task must retry throttling first, for several minutes with jitter, so a finding burst is not dropped."
  }
  assert {
    condition     = jsondecode(aws_sfn_state_machine.orchestrator.definition).TimeoutSeconds == 86400 + 7200
    error_message = "Executions need an overall time limit, or the ExecutionsTimedOut alarm can never fire."
  }
  assert {
    condition = (
      jsondecode(aws_cloudwatch_event_rule.execution_timed_out.event_pattern).source == ["aws.states"] &&
      jsondecode(aws_cloudwatch_event_rule.execution_timed_out.event_pattern).detail.status == ["TIMED_OUT"] &&
      jsondecode(aws_cloudwatch_event_rule.execution_timed_out.event_pattern).detail.stateMachineArn == [aws_sfn_state_machine.orchestrator.arn] &&
      aws_cloudwatch_event_target.record_timeout.arn == aws_lambda_function.record_timeout.arn &&
      aws_lambda_function.record_timeout.environment[0].variables.STATE_MACHINE_ARN == aws_sfn_state_machine.orchestrator.arn &&
      aws_lambda_function.record_timeout.dead_letter_config[0].target_arn == aws_sns_topic.notifications.arn
    )
    error_message = "A timed-out execution runs no catch state, so its findings must reach the ledger through record_timeout, and a failed recording must notify."
  }
  assert {
    condition = alltrue([
      for name, state in jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States :
      try(state.Parameters["workflow_execution_arn.$"], "") == "$$.Execution.Id"
      if startswith(name, "Record") || name == "ExecuteRemediation" || name == "RecheckGuardrails"
    ])
    error_message = "Every ledger write, the playbook start and the recheck must carry the execution ARN."
  }
  assert {
    condition = (
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.RecheckGuardrails.Parameters["approval.$"] == "$.approval_result" &&
      jsondecode(aws_sfn_state_machine.orchestrator.definition).States.ProcessFindings.ItemProcessor.States.RequestApproval.Parameters.Payload["workflow_execution_arn.$"] == "$$.Execution.Id" &&
      aws_lambda_function.check_guardrails.environment[0].variables.PENDING_APPROVALS_TABLE_NAME == aws_dynamodb_table.pending_approvals.name &&
      contains([for s in jsondecode(aws_iam_role_policy.check_guardrails.policy).Statement : s.Resource if s.Action == ["dynamodb:GetItem"]], aws_dynamodb_table.pending_approvals.arn)
    )
    error_message = "The recheck must verify the approval against the reserved pending-approvals item, not the task output alone."
  }
  assert {
    condition     = aws_lambda_function.execute_remediation.environment[0].variables.OWNED_S3_DOCUMENT_NAME == aws_ssm_document.s3_public_access_remediation.name
    error_message = "execute_remediation must know this deployment's S3 document, or it drops ExpectedBucketOwner."
  }
  assert {
    condition     = aws_sfn_state_machine.orchestrator.logging_configuration[0].include_execution_data == false
    error_message = "Execution data would log the approval task token."
  }
  assert {
    condition     = jsondecode(aws_iam_role.state_machine.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "123456789012"
    error_message = "The state machine role must trust Step Functions only for this account."
  }
  assert {
    condition     = aws_lambda_function.request_approval.environment[0].variables.APPROVAL_TIMEOUT_SECONDS == "86400"
    error_message = "The approval message must state the configured timeout."
  }
}

run "approval_timeout_cannot_outlive_the_link" {
  command = plan
  variables {
    approval_timeout_seconds = 90000
  }
  expect_failures = [var.approval_timeout_seconds]
}

run "execution_timeout_can_be_set" {
  command = plan
  variables {
    approval_timeout_seconds  = 600
    execution_timeout_seconds = 4200
  }
  assert {
    condition     = jsondecode(aws_sfn_state_machine.orchestrator.definition).TimeoutSeconds == 4200
    error_message = "An explicit execution_timeout_seconds must reach the state machine."
  }
}

run "execution_timeout_must_outlast_the_approval" {
  command = plan
  variables {
    approval_timeout_seconds  = 86400
    execution_timeout_seconds = 4000
  }
  expect_failures = [aws_sfn_state_machine.orchestrator]
}

run "execution_timeout_rejects_too_short_values" {
  command = plan
  variables {
    execution_timeout_seconds = 60
  }
  expect_failures = [var.execution_timeout_seconds]
}

run "wiz_bridge_settings_reach_the_function" {
  command = apply
  variables {
    enable_wiz_finding_bridge          = true
    enable_lambda_reserved_concurrency = false
    wiz_finding_bridge = {
      minimum_severity            = "MEDIUM"
      severity_field_path         = "issue.severity"
      title_field_path            = "issue.name"
      resource_field_path         = "issue.entity"
      resource_id_field_path      = "issue.entity.arn"
      id_field_path               = "issue.id"
      vulnerability_id_field_path = "issue.cve"
      ec2_target_account_ids      = ["123456789012", "333333333333"]
      resource_region_field_path  = "issue.entity.region"
      resource_account_field_path = "issue.entity.account"
    }
  }
  assert {
    condition = alltrue([for key, value in {
      MIN_SEVERITY                = "MEDIUM"
      SEVERITY_FIELD_PATH         = "issue.severity"
      TITLE_FIELD_PATH            = "issue.name"
      RESOURCE_FIELD_PATH         = "issue.entity"
      RESOURCE_ID_FIELD_PATH      = "issue.entity.arn"
      ID_FIELD_PATH               = "issue.id"
      VULNERABILITY_ID_FIELD_PATH = "issue.cve"
      EC2_TARGET_ACCOUNT_IDS      = "123456789012,333333333333"
      RESOURCE_REGION_FIELD_PATH  = "issue.entity.region"
      RESOURCE_ACCOUNT_FIELD_PATH = "issue.entity.account"
    } : module.wiz_finding_bridge[0].function_settings.environment[key] == value])
    error_message = "Every wiz_finding_bridge setting must reach the bridge function."
  }
  assert {
    condition     = module.wiz_finding_bridge[0].function_settings.reserved_concurrent_executions == null
    error_message = "enable_lambda_reserved_concurrency = false must reach the bridge function."
  }
}

run "wiz_bridge_keeps_the_module_defaults" {
  command = apply
  variables {
    enable_wiz_finding_bridge = true
  }
  assert {
    condition     = module.wiz_finding_bridge[0].function_settings.environment["MIN_SEVERITY"] == "HIGH" && module.wiz_finding_bridge[0].function_settings.environment["TITLE_FIELD_PATH"] == "title" && module.wiz_finding_bridge[0].function_settings.environment["EC2_TARGET_ACCOUNT_IDS"] == "" && !contains(keys(module.wiz_finding_bridge[0].function_settings.environment), "VULNERABILITY_ID_FIELD_PATH")
    error_message = "Settings left out must keep the module's defaults."
  }
  assert {
    condition     = module.wiz_finding_bridge[0].function_settings.reserved_concurrent_executions == 5
    error_message = "The bridge function reserves 5 by default."
  }
}

run "patch_now_role_is_not_created_by_default" {
  command = plan
  assert {
    condition     = length(aws_iam_role.patch_now) == 0
    error_message = "No patch-now role without patch_now_github_repository."
  }
}

run "patch_now_role_trusts_only_the_patch_now_environment" {
  command = apply
  variables {
    patch_now_github_repository = { owner = "example-org", name = "aws-remediation-orchestrator" }
  }
  assert {
    condition     = jsondecode(aws_iam_role.patch_now[0].assume_role_policy).Statement[0].Principal.Federated == "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    error_message = "The patch-now role must trust the account's GitHub OIDC provider."
  }
  assert {
    condition     = jsondecode(aws_iam_role.patch_now[0].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com" && jsondecode(aws_iam_role.patch_now[0].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-org/aws-remediation-orchestrator:environment:patch-now"
    error_message = "The patch-now role must trust only the repository's patch-now environment."
  }
  assert {
    condition     = output.member_account_config.hub.patch_now_role_arn == "arn:aws:iam::123456789012:role/${aws_iam_role.patch_now[0].name}"
    error_message = "Members must trust the created patch-now role."
  }
}

run "patch_now_role_arn_is_known_at_plan_time" {
  command = plan
  variables {
    patch_now_github_repository = { owner = "example-org", name = "aws-remediation-orchestrator" }
  }
  assert {
    condition     = output.patch_now_role_arn == "arn:aws:iam::123456789012:role/remediation-orchestrator-patch-now-role"
    error_message = "Members in the same apply need the role ARN at plan time."
  }
}

run "patch_now_role_trusts_the_immutable_subject" {
  command = apply
  variables {
    patch_now_github_repository = { owner = "example-org", name = "aws-remediation-orchestrator", owner_id = "123456", repository_id = "456789" }
  }
  assert {
    condition     = jsondecode(aws_iam_role.patch_now[0].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-org@123456/aws-remediation-orchestrator@456789:environment:patch-now"
    error_message = "With both IDs the role must trust only the immutable subject."
  }
}

run "patch_now_repository_ids_go_together" {
  command = plan
  variables {
    patch_now_github_repository = { owner = "example-org", name = "repo", owner_id = "123456" }
  }
  expect_failures = [var.patch_now_github_repository]
}

run "patch_now_repository_must_be_owner_slash_name" {
  command = plan
  variables {
    patch_now_github_repository = { owner = "not an owner", name = "repo" }
  }
  expect_failures = [var.patch_now_github_repository]
}
