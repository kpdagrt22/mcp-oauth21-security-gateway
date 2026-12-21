output "alb_dns_name" {
  description = "Public DNS name of the gateway ALB; map this to your ACM certificate hostname."
  value       = aws_lb.gateway.dns_name
}

output "ecs_cluster_name" {
  description = "Name of the ECS cluster."
  value       = aws_ecs_cluster.gateway.name
}

output "ecs_service_name" {
  description = "Name of the ECS Fargate gateway service."
  value       = aws_ecs_service.gateway.name
}

output "task_definition_arn" {
  description = "ARN of the gateway ECS task definition."
  value       = aws_ecs_task_definition.gateway.arn
}

output "ecr_repository_url" {
  description = "ECR repository URL for the gateway image."
  value       = aws_ecr_repository.gateway.repository_url
}

output "container_image" {
  description = "Container image URI referenced by the task definition."
  value       = "${aws_ecr_repository.gateway.repository_url}:${var.image_tag}"
}

output "rds_endpoint" {
  description = "RDS PostgreSQL endpoint (host:port)."
  value       = aws_db_instance.postgres.endpoint
}

output "rds_port" {
  description = "RDS PostgreSQL port."
  value       = aws_db_instance.postgres.port
}

output "database_url_secret_arn" {
  description = "Secrets Manager ARN holding GATEWAY_DATABASE_URL."
  value       = aws_secretsmanager_secret.database_url.arn
}

output "jwt_private_key_secret_arn" {
  description = "Secrets Manager ARN holding GATEWAY_JWT_PRIVATE_KEY."
  value       = aws_secretsmanager_secret.jwt_private_key.arn
}

output "trace_kek_secret_arn" {
  description = "Secrets Manager ARN holding GATEWAY_TRACE_KEK."
  value       = aws_secretsmanager_secret.trace_kek.arn
}

output "gateway_log_group_name" {
  description = "KMS-encrypted CloudWatch Logs group for gateway tasks."
  value       = aws_cloudwatch_log_group.gateway.name
}

output "gateway_task_security_group_id" {
  description = "Security group attached to Fargate gateway tasks."
  value       = aws_security_group.tasks.id
}

output "metrics_security_group_id" {
  description = "Security group attached to Fargate gateway tasks (port 9090 access controlled by metrics_allowed_cidrs)."
  value       = aws_security_group.tasks.id
}

output "created_interface_endpoint_ids" {
  description = "Map of newly created interface endpoints keyed by AWS service name (e.g. logs, secretsmanager, kms)."
  value       = { for service, endpoint in aws_vpc_endpoint.extra : service => endpoint.id }
}
