data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

data "aws_ec2_managed_prefix_list" "s3" {
  name = "com.amazonaws.${data.aws_region.current.region}.s3"
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  name       = "${var.name_prefix}-${var.environment}"

  tags = {
    Project     = "mcp-oauth21-security-gateway"
    Environment = var.environment
    ManagedBy   = "terraform"
    CostCenter  = "portfolio-lab"
  }

  extra_interface_services = var.create_missing_interface_endpoints ? toset([
    for service in var.additional_interface_endpoints : service
    if !contains(keys(var.interface_endpoint_ids), service)
  ]) : toset([])

  ecs_environment = concat(
    [
      { name = "GATEWAY_ENV", value = var.environment },
      { name = "GATEWAY_HTTP_ADDR", value = ":8080" },
      { name = "GATEWAY_METRICS_ADDR", value = ":9090" },
      { name = "GATEWAY_OAUTH_ISSUER", value = var.oauth_issuer },
      { name = "GATEWAY_AUDIENCE", value = var.audience },
      { name = "GATEWAY_UPSTREAM_MCP_URL", value = var.upstream_mcp_url },
      { name = "GATEWAY_POLICY_PATH", value = "/app/configs/policy.example.json" },
      { name = "GATEWAY_TRACE_KEY_ID", value = "${local.name}-platform" },
      { name = "OTEL_SERVICE_NAME", value = var.otel_service_name },
    ],
    var.otel_exporter_otlp_endpoint != "" ? [
      { name = "OTEL_EXPORTER_OTLP_ENDPOINT", value = var.otel_exporter_otlp_endpoint },
    ] : []
  )
}
