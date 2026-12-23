# Optional second intake path: Wiz webhook deliveries are imported into
# Security Hub as ASFF findings, and from there reach the state machine
# through the same EventBridge rule as every other finding. Match them in
# the policy registry with generator_id prefix "wiz/".

module "wiz_finding_bridge" {
  source = "./modules/wiz-finding-bridge"
  count  = var.enable_wiz_finding_bridge ? 1 : 0

  name_prefix             = local.name_prefix
  notification_email      = var.notification_email
  code_signing_config_arn = var.code_signing_config_arn

  reserved_concurrent_executions = var.enable_lambda_reserved_concurrency ? 5 : null

  minimum_severity            = var.wiz_finding_bridge.minimum_severity
  severity_field_path         = var.wiz_finding_bridge.severity_field_path
  title_field_path            = var.wiz_finding_bridge.title_field_path
  resource_field_path         = var.wiz_finding_bridge.resource_field_path
  resource_id_field_path      = var.wiz_finding_bridge.resource_id_field_path
  id_field_path               = var.wiz_finding_bridge.id_field_path
  vulnerability_id_field_path = var.wiz_finding_bridge.vulnerability_id_field_path
  ec2_target_account_ids      = var.wiz_finding_bridge.ec2_target_account_ids
  resource_region_field_path  = var.wiz_finding_bridge.resource_region_field_path
  resource_account_field_path = var.wiz_finding_bridge.resource_account_field_path
}
