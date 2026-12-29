variable "name_prefix" {
  type        = string
  description = "Prefix used for naming all resources created by this module. Lowercase letters, digits and hyphens, at most 32 characters. The access-logs bucket name (prefix + 26 characters + the region's name) must also fit S3's 63-character limit, which a plan checks against the actual region."
  default     = "remediation-orchestrator"

  validation {
    # Bucket names need lowercase; Lambda function, SNS topic and SQS queue
    # names reject dots. 32: the longest derived IAM role name is prefix +
    # "-revoke-sessions-automation-role" (32), and IAM allows 64.
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,31}$", var.name_prefix))
    error_message = "name_prefix must be 1-32 lowercase letters, digits or hyphens, starting with a letter or digit."
  }
}

variable "notification_email" {
  type        = string
  description = "Email address subscribed to the results/approval SNS topic. Leave empty to skip and wire your own subscription (Slack, PagerDuty, etc.) to the topic output instead."
  default     = ""
}

variable "approval_timeout_seconds" {
  type        = number
  description = "How long an approval-required remediation waits for a human response before the Step Functions task times out and the finding is left unremediated."
  default     = 86400 # 24 hours

  validation {
    # The callback refuses a decision once the pending item's 24-hour expiry
    # passes (remediation_common/approvals.py), so a longer wait could only
    # end in a timeout.
    condition     = var.approval_timeout_seconds >= 60 && var.approval_timeout_seconds <= 86400 && floor(var.approval_timeout_seconds) == var.approval_timeout_seconds
    error_message = "approval_timeout_seconds must be a whole number from 60 to 86400 (the approval link's 24-hour lifetime)."
  }
}

variable "execution_timeout_seconds" {
  type        = number
  description = <<-EOT
    Overall time limit for one state machine execution (one Security Hub
    event). An execution still running past it is stopped, and the
    ExecutionsTimedOut alarm fires. null (the default) uses
    approval_timeout_seconds plus two hours, which covers one approval wait
    and the throttling retries of every other step. It must be at least
    approval_timeout_seconds plus one hour. A batch with more than five
    findings waiting for approval at once waits in turns and can exceed it;
    raise it if your events carry such batches.
  EOT
  default     = null

  validation {
    condition     = var.execution_timeout_seconds == null || (try(var.execution_timeout_seconds >= 3660 && var.execution_timeout_seconds <= 31536000 && floor(var.execution_timeout_seconds) == var.execution_timeout_seconds, false))
    error_message = "execution_timeout_seconds must be null or a whole number of seconds from 3660 to 31536000 (one year, the Step Functions maximum)."
  }
}

variable "evidence_export_schedule" {
  type        = string
  description = "EventBridge schedule expression for exporting ledger entries as compliance evidence."
  default     = "rate(1 day)"
}

variable "evidence_lookback_hours" {
  type        = number
  description = "Length in hours of each fixed UTC evidence period (24 = whole UTC days). Each run re-exports the last two ended periods, so keep the evidence_export_schedule interval at or below this."
  default     = 24

  validation {
    # Periods are aligned to the epoch; a length that neither divides a day
    # nor is whole days (e.g. 25) would start periods at drifting hours.
    condition     = var.evidence_lookback_hours >= 1 && floor(var.evidence_lookback_hours) == var.evidence_lookback_hours && (24 % max(var.evidence_lookback_hours, 1) == 0 || var.evidence_lookback_hours % 24 == 0)
    error_message = "evidence_lookback_hours must be a whole number of hours that divides 24 (1, 2, 3, 4, 6, 8, 12, 24) or is a multiple of 24."
  }
}

variable "policy_registry_seed" {
  description = <<-EOT
    Initial policy-registry items, keyed by match_id. See docs/POLICY_REGISTRY.md
    for the full schema. A "default" item is required - it's the fallback
    applied when nothing else matches, and Terraform will fail validation
    without one.

    action_document may reference either an SSM document this module
    creates (terraform/ssm-documents.tf) or one from another deployment
    entirely, as long as its ARN is included in external_ssm_document_arns
    so this module's execution role is granted permission to start it.
  EOT
  type = map(object({
    match_field           = string
    match_value           = string
    mode                  = string
    action_document       = optional(string, "")
    action_document_owner = optional(string, "self")
    nist_controls         = optional(list(string), [])
    max_actions_per_hour  = optional(number, 10)
    severity_threshold    = optional(string, null)
    resource_type         = optional(string, "")
    product               = optional(string, "")
    description           = string
  }))

  validation {
    condition     = contains(keys(var.policy_registry_seed), "default")
    error_message = "policy_registry_seed must include a \"default\" item."
  }

  validation {
    # The values remediation_common/policy.py and the state machine's
    # ModeChoice accept; anything else would fail every matching finding.
    condition     = alltrue([for item in values(var.policy_registry_seed) : contains(["auto", "approval_required", "dry_run", "ignore"], item.mode)])
    error_message = "Every policy_registry_seed item's mode must be one of auto, approval_required, dry_run, ignore."
  }
}

variable "external_ssm_document_arns" {
  type        = list(string)
  description = <<-EOT
    ARNs of SSM Automation documents owned by other deployments that a
    policy_registry_seed item points at via action_document. The
    orchestrator's execution role is granted ssm:StartAutomationExecution
    on exactly these ARNs plus the documents it creates itself - nothing
    broader.

    Trust model: an external document runs with this deployment's
    privileges (the execution role may pass every playbook automation
    role), so whoever can edit the document controls what runs. List only
    documents you control. Each entry must be a full SSM document ARN, no
    wildcards. External documents run for findings from this (hub) account
    only; in org mode a member account's execution role can start only
    this deployment's own documents. See docs/POLICY_REGISTRY.md.
  EOT
  default     = []

  validation {
    # The account is empty for Amazon-owned documents (AWS-*).
    condition     = alltrue([for arn in var.external_ssm_document_arns : can(regex("^arn:aws(-us-gov|-cn)?:ssm:[a-z0-9-]+:([0-9]{12})?:document/[A-Za-z0-9_.-]{3,128}$", arn))])
    error_message = "Each external_ssm_document_arns entry must be a full SSM document ARN (arn:<partition>:ssm:<region>:<account>:document/<name>, account empty for Amazon-owned documents) with no wildcards."
  }
}

variable "org_member_account_ids" {
  type        = list(string)
  description = <<-EOT
    Org mode. Deploy this module in the account that receives the
    organization's findings (the Security Hub delegated administrator) and
    list the other accounts it should remediate in. A playbook for a
    finding from one of them then runs in that account, through roles
    created there by modules/playbook-roles. The playbook documents are
    shared with these accounts. A finding from an account that is neither
    this one nor listed here is recorded as blocked (account_not_onboarded).
    Empty keeps every playbook in this account. See docs/ORG_MODE.md.
  EOT
  default     = []

  validation {
    condition     = alltrue([for id in var.org_member_account_ids : can(regex("^[0-9]{12}$", id))])
    error_message = "org_member_account_ids must be 12-digit AWS account IDs."
  }
}

variable "open_ingress_revoke_ports" {
  type        = list(number)
  description = "Ports that RevokeOpenSshRdpIngress closes when a rule opens them to 0.0.0.0/0 or ::/0: SSH, RDP, common database and cache ports (MSSQL, Oracle, MySQL, PostgreSQL, Redis, Elasticsearch/OpenSearch, MongoDB) and self-hosted AI server ports (LiteLLM proxy 4000, Ollama 11434). No service on these ports should face the whole internet. Port 3000 is not in the default because Grafana, Gitea and Gotenberg also use it; add it if nothing of yours serves the public there, and add it where you run Flowise, whose default port it is and which attackers have exploited (CVE-2025-59528, CVE-2026-41264)."
  default     = [22, 3389, 1433, 1521, 3306, 4000, 5432, 6379, 9200, 11434, 27017]

  validation {
    condition     = length(var.open_ingress_revoke_ports) > 0 && alltrue([for p in var.open_ingress_revoke_ports : p >= 0 && p <= 65535 && floor(p) == p])
    error_message = "open_ingress_revoke_ports must list at least one whole-number port from 0 to 65535."
  }
}

variable "isolation_stop_instance" {
  type        = bool
  description = "Default for IsolateCompromisedInstance's StopInstance parameter. Stopping ends connections that a security group change leaves open, but it also ends the instance's memory state, which forensics may need."
  default     = false
}

variable "patch_now_role_arn" {
  type        = string
  description = "IAM role scripts/patch_now.py runs as, if you manage it outside this module. Passed to member accounts through member_account_config, which creates <prefix>-member-patch-now-role there, trusted by it alone. Null: the role patch_now_github_repository creates, if any; otherwise patch-now runs only in this account."
  default     = null
}

variable "patch_now_github_repository" {
  type = object({
    owner         = string
    name          = string
    owner_id      = optional(string)
    repository_id = optional(string)
  })
  description = "GitHub repository (owner and name, exact case: the OIDC subject match is case-sensitive) whose .github/workflows/patch-now.yml may assume <prefix>-patch-now-role, only from a job in its patch-now environment. Needs the account's token.actions.githubusercontent.com OIDC provider. Set owner_id and repository_id when GitHub puts them in the repository's OIDC subject, as it does for every repository created after July 15, 2026 (docs/OPERATIONS.md \"Patch now\"). Null: no role is created."
  default     = null

  validation {
    condition     = var.patch_now_github_repository == null || can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", "${var.patch_now_github_repository.owner}/${var.patch_now_github_repository.name}"))
    error_message = "patch_now_github_repository must be a GitHub owner and repository name."
  }

  validation {
    condition = var.patch_now_github_repository == null || (
      try(var.patch_now_github_repository.owner_id, null) == null && try(var.patch_now_github_repository.repository_id, null) == null
    ) || can(regex("^[0-9]+/[0-9]+$", "${var.patch_now_github_repository.owner_id}/${var.patch_now_github_repository.repository_id}"))
    error_message = "Set both owner_id and repository_id, as numeric GitHub IDs, or neither."
  }
}

variable "stale_key_max_age_days" {
  type        = number
  description = "DeactivateStaleAccessKeys treats an active key older than this as stale. 90 matches Security Hub control IAM.3."
  default     = 90
}

variable "stale_key_max_unused_days" {
  type        = number
  description = "DeactivateStaleAccessKeys treats an active key unused (or never used) for longer than this as stale. 45 matches Security Hub control IAM.22."
  default     = 45
}

variable "stale_key_exempt_tag_key" {
  type        = string
  description = "IAM users with this tag key are skipped by DeactivateStaleAccessKeys, for break-glass accounts. Empty disables the exemption."
  default     = ""
}

variable "enable_wiz_finding_bridge" {
  type        = bool
  description = "Deploy modules/wiz-finding-bridge, a webhook endpoint that imports Wiz findings into Security Hub so they enter this pipeline. See modules/wiz-finding-bridge/README.md."
  default     = false
}

variable "wiz_finding_bridge" {
  type = object({
    minimum_severity            = optional(string)
    severity_field_path         = optional(string)
    title_field_path            = optional(string)
    resource_field_path         = optional(string)
    resource_id_field_path      = optional(string)
    id_field_path               = optional(string)
    vulnerability_id_field_path = optional(string)
    ec2_target_account_ids      = optional(list(string))
    resource_region_field_path  = optional(string)
    resource_account_field_path = optional(string)
  })
  nullable    = false
  description = <<-EOT
    Settings for modules/wiz-finding-bridge when enable_wiz_finding_bridge is
    true; a key left out keeps the module's default. Without
    resource_id_field_path every finding gets a placeholder resource, so no
    playbook can act on it. See modules/wiz-finding-bridge/README.md.
  EOT
  default     = {}
}

variable "evidence_bucket_force_destroy" {
  type        = bool
  description = "Allow the evidence and access-logs S3 buckets to be destroyed even if they have objects in them. Leave false in any environment producing real compliance evidence."
  default     = false
}

variable "code_signing_config_arn" {
  type        = string
  description = "Optional ARN of an existing aws_lambda_code_signing_config to enforce code-signature validation on every function this module creates. Leave null to skip."
  default     = null
}

variable "lambda_log_retention_days" {
  type        = number
  description = "CloudWatch Logs retention for every Lambda function's log group."
  default     = 365
}

variable "enable_lambda_reserved_concurrency" {
  type        = bool
  description = <<-EOT
    Whether to set reserved_concurrent_executions on this module's Lambda
    functions. The defaults (10-20 per function, ~130 total) assume an
    account with normal Lambda concurrency headroom (the standard 1,000
    unreserved default). A newly created account can start with an
    account-wide concurrency limit as low as 10, in which case reserving
    concurrency on even one function leaves less than the minimum
    unreserved amount AWS requires and every aws_lambda_function apply
    fails with "decreases account's UnreservedConcurrentExecution below
    its minimum value". Set to false to deploy unreserved (relying on the
    account's shared pool) until a quota increase is granted, or in a
    throwaway test account where per-function isolation doesn't matter.
    See docs/PROOF.md.
  EOT
  default     = true
}

variable "tags" {
  type        = map(string)
  description = "Additional tags applied to every resource this module creates."
  default     = {}
}
