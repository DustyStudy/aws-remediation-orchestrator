# Each event is normalized once, then every finding follows the same bounded pipeline.

locals {
  # Long enough for one approval wait plus every step's throttling retries
  # (12 attempts capped at 60 s, about 6 minutes each), so only a stuck
  # execution reaches it.
  execution_timeout_seconds = coalesce(var.execution_timeout_seconds, var.approval_timeout_seconds + 7200)

  # A detector burst (run 6: about 3,000 Inspector findings in minutes) starts
  # one execution per finding, and an account with a low Lambda concurrency
  # quota throttles them. Retry throttling for several minutes, with jitter so
  # the retries spread out, before a finding falls to a failure path. A
  # throttled invocation never ran, so retrying it cannot repeat an action.
  lambda_throttle_retry = {
    ErrorEquals     = ["Lambda.TooManyRequestsException"]
    IntervalSeconds = 2
    MaxAttempts     = 12
    BackoffRate     = 2
    MaxDelaySeconds = 60
    JitterStrategy  = "FULL"
  }
}

resource "aws_cloudwatch_log_group" "state_machine" {
  name              = "/aws/vendedlogs/states/${local.name_prefix}"
  retention_in_days = var.lambda_log_retention_days
  kms_key_id        = aws_kms_key.lambda.arn
}

resource "aws_iam_role" "state_machine" {
  name = "${local.name_prefix}-state-machine-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "states.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = local.account_id }
      }
    }]
  })
}

resource "aws_iam_role_policy" "state_machine" {
  name = "${local.name_prefix}-state-machine-policy"
  role = aws_iam_role.state_machine.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          aws_lambda_function.normalize_finding.arn,
          aws_lambda_function.lookup_policy.arn,
          aws_lambda_function.check_guardrails.arn,
          aws_lambda_function.execute_remediation.arn,
          aws_lambda_function.request_approval.arn,
          aws_lambda_function.record_ledger.arn,
        ]
      },
      {
        # Required for the state machine's logging_configuration; none of
        # these actions support resource-level scoping (AWS-documented
        # requirement for Step Functions -> CloudWatch Logs delivery).
        Effect = "Allow"
        Action = [
          "logs:CreateLogDelivery",
          "logs:GetLogDelivery",
          "logs:UpdateLogDelivery",
          "logs:DeleteLogDelivery",
          "logs:ListLogDeliveries",
          "logs:PutResourcePolicy",
          "logs:DescribeResourcePolicies",
          "logs:DescribeLogGroups",
        ]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_sfn_state_machine" "orchestrator" {
  # checkov:skip=CKV_AWS_285: logging is level ALL; execution data is excluded because it would log approval task tokens and finding contents (see logging_configuration).
  name     = local.name_prefix
  role_arn = aws_iam_role.state_machine.arn
  type     = "STANDARD" # not EXPRESS: executions can wait on human approval for up to approval_timeout_seconds, and the full execution history matters for audit review.

  logging_configuration {
    log_destination = "${aws_cloudwatch_log_group.state_machine.arn}:*"
    # Execution data would log $$.Task.Token for the approval wait, and
    # finding contents. Execution history keeps the audit detail.
    include_execution_data = false
    level                  = "ALL"
  }

  tracing_configuration {
    enabled = true
  }

  definition = jsonencode({
    Comment        = "Routes a Security Hub finding through policy matching, guardrails, and (auto/approved/dry-run) remediation."
    StartAt        = "NormalizeFinding"
    TimeoutSeconds = local.execution_timeout_seconds
    States = {
      NormalizeFinding = {
        Type     = "Task"
        Resource = aws_lambda_function.normalize_finding.arn
        Retry    = [local.lambda_throttle_retry, { ErrorEquals = ["Lambda.ServiceException"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
        Next     = "ProcessFindings"
      }
      ProcessFindings = {
        Type           = "Map"
        ItemsPath      = "$.findings"
        MaxConcurrency = 5
        ResultPath     = null
        OutputPath     = null
        ItemProcessor = {
          ProcessorConfig = { Mode = "INLINE" }
          StartAt         = "CheckSkip"
          States = {
            CheckSkip = {
              Type = "Choice"
              Choices = [
                { Variable = "$.skip", BooleanEquals = true, Next = "RecordSkipped" },
              ]
              Default = "LookupPolicy"
            }
            RecordSkipped = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "guardrail_result.$"       = "$.guardrail_result"
                outcome                    = "skipped"
                decided_by                 = "system"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            LookupPolicy = {
              Type     = "Task"
              Resource = aws_lambda_function.lookup_policy.arn
              Parameters = {
                "finding.$" = "$.finding"
              }
              Retry = [local.lambda_throttle_retry, { ErrorEquals = ["Lambda.ServiceException"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              Next  = "CheckGuardrails"
              Catch = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordPipelineFailed" }]
            }
            CheckGuardrails = {
              Type     = "Task"
              Resource = aws_lambda_function.check_guardrails.arn
              Parameters = {
                "finding.$" = "$.finding"
                "policy.$"  = "$.policy"
              }
              Retry = [local.lambda_throttle_retry, { ErrorEquals = ["Lambda.ServiceException"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              Next  = "GuardrailChoice"
              Catch = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordPipelineFailed" }]
            }
            GuardrailChoice = {
              Type = "Choice"
              Choices = [
                { Variable = "$.guardrail_result.allowed", BooleanEquals = false, Next = "RecordBlocked" },
              ]
              Default = "ModeChoice"
            }
            RecordBlocked = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "guardrail_result.$"       = "$.guardrail_result"
                outcome                    = "blocked"
                decided_by                 = "system"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            ModeChoice = {
              Type = "Choice"
              Choices = [
                { Variable = "$.policy.mode", StringEquals = "ignore", Next = "RecordIgnored" },
                { Variable = "$.policy.mode", StringEquals = "dry_run", Next = "RecordDryRun" },
                { Variable = "$.policy.mode", StringEquals = "approval_required", Next = "RequestApproval" },
                { Variable = "$.policy.mode", StringEquals = "auto", Next = "SetDecidedBySystem" },
              ]
              Default = "RecordIgnored" # unrecognized mode - fail closed to no-op, never to auto-execute.
            }
            RecordIgnored = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "guardrail_result.$"       = "$.guardrail_result"
                outcome                    = "skipped"
                decided_by                 = "system"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            RecordDryRun = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "guardrail_result.$"       = "$.guardrail_result"
                outcome                    = "dry_run"
                decided_by                 = "system"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            RequestApproval = {
              Type     = "Task"
              Resource = "arn:${local.partition}:states:::lambda:invoke.waitForTaskToken"
              Parameters = {
                FunctionName = aws_lambda_function.request_approval.arn
                Payload = {
                  "finding.$"    = "$.finding"
                  "policy.$"     = "$.policy"
                  "task_token.$" = "$$.Task.Token"
                  # Stored on the pending item so the recheck can bind the
                  # approval to this execution.
                  "workflow_execution_arn.$" = "$$.Execution.Id"
                }
              }
              TimeoutSeconds = var.approval_timeout_seconds
              ResultPath     = "$.approval_result"
              Retry          = [local.lambda_throttle_retry]
              Catch = [
                { ErrorEquals = ["States.Timeout"], ResultPath = "$.error", Next = "SetDeniedByTimeout" },
                { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordPipelineFailed" },
              ]
              Next = "ApprovalDecision"
            }
            SetDeniedByTimeout = {
              Type       = "Pass"
              Result     = { actor = "system (approval timed out)" }
              ResultPath = "$.actor"
              Next       = "RecordDenied"
            }
            ApprovalDecision = {
              Type = "Choice"
              Choices = [
                { Variable = "$.approval_result.decision", StringEquals = "approve", Next = "SetDecidedByHumanApproved" },
                { Variable = "$.approval_result.decision", StringEquals = "deny", Next = "SetDeniedByHuman" },
              ]
              Default = "SetDeniedByTimeout"
            }
            SetDeniedByHuman = {
              Type       = "Pass"
              Parameters = { "actor.$" = "$.approval_result.decided_by" }
              ResultPath = "$.actor"
              Next       = "RecordDenied"
            }
            RecordDenied = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "guardrail_result.$"       = "$.guardrail_result"
                outcome                    = "denied"
                "decided_by.$"             = "$.actor.actor"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            SetDecidedByHumanApproved = {
              Type       = "Pass"
              Parameters = { "actor.$" = "$.approval_result.decided_by" }
              ResultPath = "$.actor"
              Next       = "RecheckGuardrails"
            }
            # An approval can wait for approval_timeout_seconds. Re-evaluate the
            # circuit breaker and do-not-remediate tag before acting on it, and
            # confirm the approval against the item approval_callback reserved:
            # the task output alone could come from anyone holding the token.
            RecheckGuardrails = {
              Type     = "Task"
              Resource = aws_lambda_function.check_guardrails.arn
              Parameters = {
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                recheck                    = true
                "approval.$"               = "$.approval_result"
                "workflow_execution_arn.$" = "$$.Execution.Id"
              }
              ResultSelector = { "guardrail_result.$" = "$.guardrail_result" }
              ResultPath     = "$.recheck"
              Retry          = [local.lambda_throttle_retry, { ErrorEquals = ["Lambda.ServiceException"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              Catch          = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordPipelineFailed" }]
              Next           = "RecheckChoice"
            }
            RecheckChoice = {
              Type = "Choice"
              Choices = [
                { Variable = "$.recheck.guardrail_result.allowed", BooleanEquals = true, Next = "ExecuteRemediation" },
              ]
              Default = "RecordBlockedAfterApproval" # anything but an explicit allow fails closed.
            }
            RecordBlockedAfterApproval = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "guardrail_result.$"       = "$.recheck.guardrail_result"
                outcome                    = "blocked"
                "decided_by.$"             = "$.actor.actor"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            SetDecidedBySystem = {
              Type       = "Pass"
              Result     = { actor = "system" }
              ResultPath = "$.actor"
              Next       = "ExecuteRemediation"
            }
            ExecuteRemediation = {
              Type     = "Task"
              Resource = aws_lambda_function.execute_remediation.arn
              Parameters = {
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "workflow_execution_arn.$" = "$$.Execution.Id"
              }
              ResultPath = "$.exec"
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["Lambda.ServiceException"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              Catch = [
                { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordExecutionFailed" },
              ]
              Next = "RecordExecuted"
            }
            RecordExecuted = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "guardrail_result.$"       = "$.guardrail_result"
                "outcome.$"                = "$.exec.outcome"
                "decided_by.$"             = "$.actor.actor"
                "execution_id.$"           = "$.exec.execution_id"
                "execution_status.$"       = "$.exec.execution_status"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            RecordExecutionFailed = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                "policy.$"                 = "$.policy"
                "guardrail_result.$"       = "$.guardrail_result"
                outcome                    = "failed"
                "decided_by.$"             = "$.actor.actor"
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
            RecordPipelineFailed = {
              Type     = "Task"
              Resource = aws_lambda_function.record_ledger.arn
              Parameters = {
                "timestamp.$"              = "$$.State.EnteredTime"
                "workflow_execution_arn.$" = "$$.Execution.Id"
                "finding.$"                = "$.finding"
                outcome                    = "failed"
                decided_by                 = "system"
                guardrail_result           = { allowed = false, "reason.$" = "$.error.Error" }
              }
              ResultPath = null
              OutputPath = null
              Retry      = [local.lambda_throttle_retry, { ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 2, MaxAttempts = 3, BackoffRate = 2 }]
              End        = true
            }
          }
        }
        End = true
      }
    }
  })

  tags = local.common_tags

  lifecycle {
    precondition {
      # Cross-variable check here, not in a validation block, so Terraform 1.5 to 1.8 can run it.
      condition     = local.execution_timeout_seconds >= var.approval_timeout_seconds + 3600
      error_message = "execution_timeout_seconds must be at least approval_timeout_seconds plus 3600, or an approved finding could be stopped mid-run."
    }
  }
}
