# EC2 playbooks this module owns. Like ssm-documents.tf, every document
# takes ResourceArn and FindingId, which is all execute_remediation passes,
# and gives every other parameter a default.

# --- Open SSH/RDP revocation -------------------------------------------------
# Suggested mode: "auto". Revoking an internet-wide 22/3389 rule can only
# reduce exposure, and running it twice is a no-op. Rules from narrower
# CIDRs are left alone.

resource "aws_ssm_document" "revoke_open_ssh_rdp" {
  name            = "${local.name_prefix}-RevokeOpenSshRdpIngress"
  document_type   = "Automation"
  document_format = "YAML"
  permissions     = local.document_share
  tags            = local.common_tags

  content = yamlencode({
    schemaVersion = "0.3"
    description   = "Revokes security group ingress rules that open a risky port (SSH, RDP, database and AI server ports by default) to 0.0.0.0/0 or ::/0."
    assumeRole    = "{{ AutomationAssumeRole }}"
    parameters = {
      ResourceArn = {
        type        = "String"
        description = "ARN of the flagged security group."
      }
      RiskyPorts = {
        type        = "String"
        description = "Comma-separated ports. An internet-wide ingress rule that covers any of them is revoked."
        default     = join(",", var.open_ingress_revoke_ports)
      }
      FindingId = {
        type        = "String"
        description = "Security Hub finding ID, for traceability."
        default     = "unspecified"
      }
      NotificationTopicArn = {
        type    = "String"
        default = aws_sns_topic.notifications.arn
      }
      AutomationAssumeRole = {
        type    = "String"
        default = module.playbook_roles.role_arns["sg_automation"]
      }
    }
    mainSteps = [
      {
        name   = "RevokeOpenIngress"
        action = "aws:executeScript"
        inputs = {
          Runtime      = "python3.11"
          Handler      = "handler"
          InputPayload = { ResourceArn = "{{ ResourceArn }}", RiskyPorts = "{{ RiskyPorts }}" }
          Script       = file("${path.module}/ssm-documents/scripts/revoke_open_ssh_rdp.py")
        }
        outputs = [
          { Name = "GroupId", Selector = "$.Payload.GroupId", Type = "String" },
          { Name = "RevokedRules", Selector = "$.Payload.RevokedRules", Type = "String" },
        ]
      },
      {
        name   = "NotifyStep"
        action = "aws:executeAwsApi"
        isEnd  = true
        inputs = {
          Service  = "sns"
          Api      = "Publish"
          TopicArn = "{{ NotificationTopicArn }}"
          Subject  = "Security group {{ RevokeOpenIngress.GroupId }} - internet-wide ingress revoked"
          Message  = <<-EOT
            Revoked these internet-wide ingress rules (ports {{ RiskyPorts }}) on security group
            {{ RevokeOpenIngress.GroupId }} in response to finding {{ FindingId }}:
            {{ RevokeOpenIngress.RevokedRules }}
          EOT
        }
      },
    ]
  })
}

# --- Compromised instance isolation -----------------------------------------
# Suggested mode: "approval_required". Isolation cuts every connection to
# the instance, which is an outage if the finding is a false positive.

resource "aws_ssm_document" "isolate_compromised_instance" {
  name            = "${local.name_prefix}-IsolateCompromisedInstance"
  document_type   = "Automation"
  document_format = "YAML"
  permissions     = local.document_share
  tags            = local.common_tags

  content = yamlencode({
    schemaVersion = "0.3"
    description   = "Snapshots and network-isolates an EC2 instance flagged by a finding, and optionally stops it."
    assumeRole    = "{{ AutomationAssumeRole }}"
    parameters = {
      ResourceArn = {
        type        = "String"
        description = "ARN of the flagged EC2 instance."
      }
      FindingId = {
        type        = "String"
        description = "Security Hub finding ID, used to tag the instance and snapshots."
        default     = "unspecified"
      }
      StopInstance = {
        type          = "String"
        description   = "Also stop the instance, which ends connections the security group change doesn't."
        default       = var.isolation_stop_instance ? "true" : "false"
        allowedValues = ["true", "false"]
      }
      NamePrefix = {
        type        = "String"
        description = "Prefix for the per-VPC isolation security group name."
        default     = local.name_prefix
      }
      NotificationTopicArn = {
        type    = "String"
        default = aws_sns_topic.notifications.arn
      }
      AutomationAssumeRole = {
        type    = "String"
        default = module.playbook_roles.role_arns["isolation_automation"]
      }
    }
    mainSteps = [
      {
        name   = "IsolateInstance"
        action = "aws:executeScript"
        inputs = {
          Runtime = "python3.11"
          Handler = "handler"
          InputPayload = {
            ResourceArn = "{{ ResourceArn }}"
            FindingId   = "{{ FindingId }}"
            NamePrefix  = "{{ NamePrefix }}"
          }
          Script = file("${path.module}/ssm-documents/scripts/isolate_instance.py")
        }
        outputs = [
          { Name = "InstanceId", Selector = "$.Payload.InstanceId", Type = "String" },
          { Name = "IsolationSecurityGroupId", Selector = "$.Payload.IsolationSecurityGroupId", Type = "String" },
          { Name = "SnapshotIds", Selector = "$.Payload.SnapshotIds", Type = "StringList" },
        ]
      },
      {
        name   = "CheckIfShouldStop"
        action = "aws:branch"
        inputs = {
          Choices = [
            { NextStep = "StopInstanceStep", Variable = "{{ StopInstance }}", StringEquals = "true" }
          ]
          Default = "NotifyStep"
        }
      },
      {
        name   = "StopInstanceStep"
        action = "aws:executeAwsApi"
        inputs = {
          Service     = "ec2"
          Api         = "StopInstances"
          InstanceIds = ["{{ IsolateInstance.InstanceId }}"]
        }
      },
      {
        name   = "NotifyStep"
        action = "aws:executeAwsApi"
        isEnd  = true
        inputs = {
          Service  = "sns"
          Api      = "Publish"
          TopicArn = "{{ NotificationTopicArn }}"
          Subject  = "EC2 instance {{ IsolateInstance.InstanceId }} isolated"
          Message  = <<-EOT
            Instance {{ IsolateInstance.InstanceId }} was tagged, its volumes were
            snapshotted ({{ IsolateInstance.SnapshotIds }}), and every network
            interface now uses isolation security group
            {{ IsolateInstance.IsolationSecurityGroupId }}. StopInstance was
            {{ StopInstance }}. Finding: {{ FindingId }}.
          EOT
        }
      },
    ]
  })
}

# --- Windows emergency patching ---------------------------------------------
# Suggested mode: "auto" with a tight rate limit, for an actively exploited
# CVE. Installing updates can reboot the instance; RebootOption decides
# whether that downtime happens now. scripts/patch_now.py also runs it
# org-wide, rate-controlled. Takes InstanceId rather than ResourceArn because
# a rate-controlled run hands each child an instance ID; execute_remediation
# maps a finding's ARN to it.

resource "aws_ssm_document" "patch_windows_instance" {
  name            = "${local.name_prefix}-PatchWindowsInstance"
  document_type   = "Automation"
  document_format = "YAML"
  permissions     = local.document_share
  tags            = local.common_tags

  content = yamlencode({
    schemaVersion = "0.3"
    description   = "Installs Windows updates on an SSM-managed Windows instance: the named KBs, or else everything the patch baseline approves."
    assumeRole    = "{{ AutomationAssumeRole }}"
    parameters = {
      InstanceId = {
        type           = "String"
        description    = "ID of the Windows instance to patch."
        allowedPattern = "^(i|mi)-[0-9a-f]{8,17}$"
      }
      KbIds = {
        type           = "String"
        description    = "Comma-separated KB IDs (KB5012345,KB5012346) to install now. Empty runs the patch baseline instead."
        default        = ""
        allowedPattern = "^$|^KB[0-9]{6,7}(,KB[0-9]{6,7})*$"
      }
      RebootOption = {
        type          = "String"
        description   = "RebootIfNeeded reboots when an update needs it (IIS is down meanwhile); NoReboot leaves the update pending until the next reboot."
        default       = "RebootIfNeeded"
        allowedValues = ["RebootIfNeeded", "NoReboot"]
      }
      FindingId = {
        type        = "String"
        description = "Finding ID, or the patch-now run, for traceability."
        default     = "unspecified"
      }
      NotificationTopicArn = {
        type    = "String"
        default = aws_sns_topic.notifications.arn
      }
      AutomationAssumeRole = {
        type    = "String"
        default = module.playbook_roles.role_arns["patch_automation"]
      }
    }
    mainSteps = [
      {
        # An instance SSM doesn't know (empty list) fails here too.
        name   = "AssertSsmOnline"
        action = "aws:assertAwsResourceProperty"
        inputs = {
          Service          = "ssm"
          Api              = "DescribeInstanceInformation"
          Filters          = [{ Key = "InstanceIds", Values = ["{{ InstanceId }}"] }]
          PropertySelector = "$.InstanceInformationList[0].PingStatus"
          DesiredValues    = ["Online"]
        }
      },
      {
        name   = "AssertWindows"
        action = "aws:assertAwsResourceProperty"
        inputs = {
          Service          = "ssm"
          Api              = "DescribeInstanceInformation"
          Filters          = [{ Key = "InstanceIds", Values = ["{{ InstanceId }}"] }]
          PropertySelector = "$.InstanceInformationList[0].PlatformType"
          DesiredValues    = ["Windows"]
        }
      },
      {
        # The default Windows baseline approves updates only after 7 days, so
        # RunPatchBaseline skips an out-of-band KB; named KBs install directly.
        name   = "ChooseInstallPath"
        action = "aws:branch"
        inputs = {
          Choices = [
            {
              NextStep = "InstallKbsNoReboot"
              And = [
                { Variable = "{{ KbIds }}", Contains = "KB" },
                { Variable = "{{ RebootOption }}", StringEquals = "NoReboot" },
              ]
            },
            { NextStep = "InstallKbs", Variable = "{{ KbIds }}", Contains = "KB" },
          ]
          Default = "RunPatchBaseline"
        }
      },
      {
        name           = "InstallKbs"
        action         = "aws:runCommand"
        timeoutSeconds = 7200
        nextStep       = "NotifyStep"
        inputs = {
          DocumentName = "AWS-InstallWindowsUpdates"
          InstanceIds  = ["{{ InstanceId }}"]
          Parameters   = { Action = "Install", IncludeKbs = "{{ KbIds }}", AllowReboot = "True" }
        }
      },
      {
        name           = "InstallKbsNoReboot"
        action         = "aws:runCommand"
        timeoutSeconds = 7200
        nextStep       = "NotifyStep"
        inputs = {
          DocumentName = "AWS-InstallWindowsUpdates"
          InstanceIds  = ["{{ InstanceId }}"]
          Parameters   = { Action = "Install", IncludeKbs = "{{ KbIds }}", AllowReboot = "False" }
        }
      },
      {
        name           = "RunPatchBaseline"
        action         = "aws:runCommand"
        timeoutSeconds = 7200
        nextStep       = "NotifyStep"
        inputs = {
          DocumentName = "AWS-RunPatchBaseline"
          InstanceIds  = ["{{ InstanceId }}"]
          Parameters   = { Operation = "Install", RebootOption = "{{ RebootOption }}" }
        }
      },
      {
        name   = "NotifyStep"
        action = "aws:executeAwsApi"
        isEnd  = true
        inputs = {
          Service  = "sns"
          Api      = "Publish"
          TopicArn = "{{ NotificationTopicArn }}"
          Subject  = "Windows instance {{ InstanceId }} patched"
          Message  = <<-EOT
            Installed Windows updates on {{ InstanceId }} (KBs: {{ KbIds }}; empty
            means the patch baseline ran). RebootOption was {{ RebootOption }}.
            Finding or run: {{ FindingId }}.
          EOT
        }
      },
    ]
  })
}
