variable "aws_region" {
  description = "AWS Region where the gateway stack is deployed (must match Project 1)."
  type        = string
  default     = "ap-south-1"

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.aws_region))
    error_message = "aws_region must be a valid AWS Region code, such as ap-south-1."
  }
}

variable "environment" {
  description = "Environment label used for resource names and default tags."
  type        = string
  default     = "dev"

  validation {
    condition     = can(regex("^[a-z0-9-]{2,12}$", var.environment))
    error_message = "environment must contain 2-12 lowercase letters, digits, or hyphens."
  }
}

variable "name_prefix" {
  description = "Short name prefix for gateway resources."
  type        = string
  default     = "mcp-gateway"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,18}$", var.name_prefix))
    error_message = "name_prefix must start with a lowercase letter and contain 2-19 lowercase letters, digits, or hyphens."
  }
}

variable "vpc_id" {
  description = "Project 1 output vpc_id."
  type        = string

  validation {
    condition     = can(regex("^vpc-[a-z0-9]+$", var.vpc_id))
    error_message = "vpc_id must be an existing VPC ID from Project 1."
  }
}

variable "vpc_cidr_block" {
  description = "Project 1 output vpc_cidr_block."
  type        = string

  validation {
    condition     = can(cidrhost(var.vpc_cidr_block, 0))
    error_message = "vpc_cidr_block must be a valid IPv4 CIDR block."
  }
}

variable "public_subnet_ids" {
  description = "Project 1 output public_subnet_ids (at least two subnets in two AZs for the public ALB)."
  type        = list(string)

  validation {
    condition     = length(var.public_subnet_ids) >= 2 && alltrue([for id in var.public_subnet_ids : can(regex("^subnet-[a-z0-9]+$", id))])
    error_message = "public_subnet_ids must contain at least two subnet IDs from Project 1."
  }
}

variable "private_subnet_ids" {
  description = "Project 1 output private_subnet_ids (at least two private subnets for Fargate and RDS)."
  type        = list(string)

  validation {
    condition     = length(var.private_subnet_ids) >= 2 && alltrue([for id in var.private_subnet_ids : can(regex("^subnet-[a-z0-9]+$", id))])
    error_message = "private_subnet_ids must contain at least two subnet IDs from Project 1."
  }
}

variable "kms_key_arn" {
  description = "Project 1 output kms_key_arn (platform customer-managed KMS key)."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/.+$", var.kms_key_arn))
    error_message = "kms_key_arn must be a valid KMS key ARN from Project 1."
  }
}

variable "interface_endpoint_ids" {
  description = "Project 1 output interface_endpoint_ids. Must contain the ECR API, ECR Docker, and STS endpoints."
  type        = map(string)

  validation {
    condition = alltrue([
      for required in ["ecr.api", "ecr.dkr", "sts"] :
      contains(keys(var.interface_endpoint_ids), required) && can(regex("^vpce-[a-z0-9]+$", lookup(var.interface_endpoint_ids, required, "")))
    ])
    error_message = "interface_endpoint_ids must include valid vpce IDs for ecr.api, ecr.dkr, and sts from Project 1."
  }
}

variable "create_missing_interface_endpoints" {
  description = "Create interface endpoints required by Fargate but absent from Project 1 (defaults: logs, secretsmanager, kms)."
  type        = bool
  default     = true
}

variable "additional_interface_endpoints" {
  description = "AWS service names (without com.amazonaws.<region>. prefix) to ensure as interface endpoints when missing."
  type        = list(string)
  default     = ["logs", "secretsmanager", "kms"]

  validation {
    condition     = alltrue([for service in var.additional_interface_endpoints : contains(["logs", "secretsmanager", "kms"], service)])
    error_message = "additional_interface_endpoints supports logs, secretsmanager, and kms."
  }
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN for the public HTTPS ALB listener (TLS 1.2+ only)."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-zA-Z-]*:acm:[a-z0-9-]+:[0-9]{12}:certificate/.+$", var.acm_certificate_arn))
    error_message = "acm_certificate_arn must be a valid ACM certificate ARN."
  }
}

variable "allowed_ingress_cidrs" {
  description = "CIDR blocks allowed to reach the public ALB on HTTPS 443."
  type        = list(string)
  default     = ["0.0.0.0/0"]

  validation {
    condition     = length(var.allowed_ingress_cidrs) > 0 && alltrue([for cidr in var.allowed_ingress_cidrs : can(cidrhost(cidr, 0))])
    error_message = "allowed_ingress_cidrs must contain at least one valid CIDR block."
  }
}

variable "metrics_allowed_cidrs" {
  description = "CIDR blocks allowed to scrape the dedicated internal metrics listener on port 9090 (never exposed through the ALB)."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.metrics_allowed_cidrs : can(cidrhost(cidr, 0))])
    error_message = "metrics_allowed_cidrs must contain valid CIDR blocks."
  }
}

variable "upstream_mcp_url" {
  description = "HTTPS base URL of the upstream MCP server."
  type        = string

  validation {
    condition     = can(regex("^https://[^\\s]+$", var.upstream_mcp_url))
    error_message = "upstream_mcp_url must be an https:// URL."
  }
}

variable "oauth_issuer" {
  description = "OAuth 2.1 issuer URL (GATEWAY_OAUTH_ISSUER)."
  type        = string

  validation {
    condition     = can(regex("^https://[^\\s]+$", var.oauth_issuer))
    error_message = "oauth_issuer must be an https:// URL."
  }
}

variable "audience" {
  description = "Gateway audience/resource URL (GATEWAY_AUDIENCE)."
  type        = string

  validation {
    condition     = can(regex("^https://[^\\s]+$", var.audience))
    error_message = "audience must be an https:// URL."
  }
}

variable "otel_exporter_otlp_endpoint" {
  description = "Optional OTLP/HTTP collector base URL; empty keeps local no-export tracing."
  type        = string
  default     = ""

  validation {
    condition     = var.otel_exporter_otlp_endpoint == "" || can(regex("^https?://[^\\s]+$", var.otel_exporter_otlp_endpoint))
    error_message = "otel_exporter_otlp_endpoint must be empty or an http(s):// URL."
  }
}

variable "otel_service_name" {
  description = "OpenTelemetry service.name resource attribute."
  type        = string
  default     = "mcp-oauth21-security-gateway"

  validation {
    condition     = length(trimspace(var.otel_service_name)) > 0
    error_message = "otel_service_name must not be empty."
  }
}

variable "image_tag" {
  description = "Immutable image tag pushed to the gateway ECR repository (must not be latest)."
  type        = string
  default     = "v1"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", var.image_tag)) && var.image_tag != "latest"
    error_message = "image_tag must be a non-latest valid ECR tag."
  }
}

variable "desired_count" {
  description = "Number of Fargate gateway tasks."
  type        = number
  default     = 1

  validation {
    condition     = var.desired_count >= 1 && var.desired_count <= 10
    error_message = "desired_count must be between 1 and 10."
  }
}

variable "task_cpu" {
  description = "Fargate task CPU units."
  type        = number
  default     = 512

  validation {
    condition     = contains([256, 512, 1024, 2048, 4096], var.task_cpu)
    error_message = "task_cpu must be a valid Fargate CPU value."
  }
}

variable "task_memory" {
  description = "Fargate task memory in MiB."
  type        = number
  default     = 1024

  validation {
    condition     = var.task_memory >= 512 && var.task_memory <= 30720
    error_message = "task_memory must be between 512 and 30720 MiB."
  }
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention in days for the gateway log group."
  type        = number
  default     = 365

  validation {
    condition = contains(
      [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653],
      var.log_retention_days
    )
    error_message = "log_retention_days must be a valid CloudWatch Logs retention value."
  }
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_engine_version" {
  description = "RDS PostgreSQL major version (line 16)."
  type        = string
  default     = "16"

  validation {
    condition     = can(regex("^16(\\.[0-9]+)?$", var.db_engine_version))
    error_message = "db_engine_version must be PostgreSQL 16."
  }
}

variable "db_name" {
  description = "Application database name."
  type        = string
  default     = "gateway"

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]{1,62}$", var.db_name))
    error_message = "db_name must be a lowercase PostgreSQL identifier."
  }
}

variable "db_username" {
  description = "RDS master username."
  type        = string
  default     = "gateway_app"

  validation {
    condition     = can(regex("^[a-z][a-z0-9_]{1,62}$", var.db_username))
    error_message = "db_username must be a lowercase PostgreSQL identifier."
  }
}

variable "db_allocated_storage" {
  description = "Initial RDS storage in GiB."
  type        = number
  default     = 20

  validation {
    condition     = var.db_allocated_storage >= 20
    error_message = "db_allocated_storage must be at least 20 GiB."
  }
}

variable "db_max_allocated_storage" {
  description = "Maximum RDS autoscaling storage in GiB (0 disables storage autoscaling)."
  type        = number
  default     = 100

  validation {
    condition     = var.db_max_allocated_storage == 0 || var.db_max_allocated_storage >= var.db_allocated_storage
    error_message = "db_max_allocated_storage must be 0 or at least db_allocated_storage."
  }
}

variable "db_backup_retention_period" {
  description = "RDS automated backup retention in days."
  type        = number
  default     = 7

  validation {
    condition     = var.db_backup_retention_period >= 7 && var.db_backup_retention_period <= 35
    error_message = "db_backup_retention_period must be between 7 and 35 days."
  }
}

variable "db_multi_az" {
  description = "Enable RDS Multi-AZ (secure default true; lab tfvars override false to reduce cost)."
  type        = bool
  default     = true
}

variable "db_deletion_protection" {
  description = "Enable RDS deletion protection (secure default true; lab tfvars override false for teardown)."
  type        = bool
  default     = true
}

variable "db_skip_final_snapshot" {
  description = "Skip the final RDS snapshot during destroy (lab teardown default true; production should set false)."
  type        = bool
  default     = true
}

variable "secret_recovery_window_in_days" {
  description = "Secrets Manager recovery window. 0 forces immediate deletion for clean lab teardown; 7-30 for production."
  type        = number
  default     = 0

  validation {
    condition     = var.secret_recovery_window_in_days == 0 || (var.secret_recovery_window_in_days >= 7 && var.secret_recovery_window_in_days <= 30)
    error_message = "secret_recovery_window_in_days must be 0 or between 7 and 30."
  }
}

variable "force_destroy_alb_log_bucket" {
  description = "Allow Terraform destroy to delete non-empty ALB access-log buckets (lab teardown default true)."
  type        = bool
  default     = true
}

variable "alb_deletion_protection" {
  description = "Enable ALB deletion protection (secure default true; lab tfvars override false for teardown)."
  type        = bool
  default     = true
}

variable "ecr_force_delete" {
  description = "Allow Terraform destroy to delete the ECR repository even when images exist (lab teardown default true)."
  type        = bool
  default     = true
}
