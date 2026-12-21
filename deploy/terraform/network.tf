resource "aws_security_group" "alb" {
  name        = "${local.name}-alb"
  description = "Public HTTPS ingress for the MCP gateway ALB."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${local.name}-alb" })
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  for_each = toset(var.allowed_ingress_cidrs)

  security_group_id = aws_security_group.alb.id
  description       = "Allow HTTPS from approved ingress CIDR ${each.value}."
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443

  tags = merge(local.tags, { Name = "${local.name}-alb-https" })
}

resource "aws_vpc_security_group_egress_rule" "alb_to_tasks" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward ALB traffic only to gateway tasks on port 8080."
  referenced_security_group_id = aws_security_group.tasks.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080

  tags = merge(local.tags, { Name = "${local.name}-alb-to-tasks" })
}

resource "aws_security_group" "tasks" {
  name        = "${local.name}-tasks"
  description = "Gateway Fargate task security group: app 8080 from ALB, metrics 9090 from approved scrapers, egress only to RDS, DNS, and AWS endpoints."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${local.name}-tasks" })
}

resource "aws_vpc_security_group_ingress_rule" "tasks_from_alb" {
  security_group_id            = aws_security_group.tasks.id
  description                  = "Allow gateway HTTP traffic from the ALB security group only."
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080

  tags = merge(local.tags, { Name = "${local.name}-tasks-from-alb" })
}

resource "aws_vpc_security_group_ingress_rule" "tasks_metrics" {
  for_each = toset(var.metrics_allowed_cidrs)

  security_group_id = aws_security_group.tasks.id
  description       = "Allow internal Prometheus scraping from ${each.value} on port 9090."
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 9090
  to_port           = 9090

  tags = merge(local.tags, { Name = "${local.name}-tasks-metrics" })
}

resource "aws_vpc_security_group_egress_rule" "tasks_to_rds" {
  security_group_id            = aws_security_group.tasks.id
  description                  = "Allow gateway tasks to reach RDS PostgreSQL."
  referenced_security_group_id = aws_security_group.rds.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432

  tags = merge(local.tags, { Name = "${local.name}-tasks-to-rds" })
}

resource "aws_vpc_security_group_egress_rule" "tasks_https_vpc" {
  security_group_id = aws_security_group.tasks.id
  description       = "Allow HTTPS to interface VPC endpoints inside the Project 1 VPC CIDR."
  cidr_ipv4         = var.vpc_cidr_block
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443

  tags = merge(local.tags, { Name = "${local.name}-tasks-https-vpc" })
}

resource "aws_vpc_security_group_egress_rule" "tasks_https_s3" {
  security_group_id = aws_security_group.tasks.id
  description       = "Allow HTTPS to the S3 managed prefix list through the Project 1 S3 Gateway endpoint."
  prefix_list_id    = data.aws_ec2_managed_prefix_list.s3.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443

  tags = merge(local.tags, { Name = "${local.name}-tasks-https-s3" })
}

resource "aws_vpc_security_group_egress_rule" "tasks_dns_udp" {
  security_group_id = aws_security_group.tasks.id
  description       = "Allow DNS queries to the VPC resolver."
  cidr_ipv4         = var.vpc_cidr_block
  ip_protocol       = "udp"
  from_port         = 53
  to_port           = 53

  tags = merge(local.tags, { Name = "${local.name}-tasks-dns-udp" })
}

resource "aws_vpc_security_group_egress_rule" "tasks_dns_tcp" {
  security_group_id = aws_security_group.tasks.id
  description       = "Allow DNS TCP fallback queries to the VPC resolver."
  cidr_ipv4         = var.vpc_cidr_block
  ip_protocol       = "tcp"
  from_port         = 53
  to_port           = 53

  tags = merge(local.tags, { Name = "${local.name}-tasks-dns-tcp" })
}

resource "aws_security_group" "rds" {
  name        = "${local.name}-rds"
  description = "Private RDS PostgreSQL security group: ingress on 5432 from gateway tasks only."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${local.name}-rds" })
}

resource "aws_vpc_security_group_ingress_rule" "rds_from_tasks" {
  security_group_id            = aws_security_group.rds.id
  description                  = "Allow PostgreSQL from gateway tasks only."
  referenced_security_group_id = aws_security_group.tasks.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432

  tags = merge(local.tags, { Name = "${local.name}-rds-from-tasks" })
}

resource "aws_security_group" "endpoints" {
  name        = "${local.name}-endpoints"
  description = "HTTPS-only access from gateway tasks to additional interface VPC endpoints."
  vpc_id      = var.vpc_id

  tags = merge(local.tags, { Name = "${local.name}-endpoints" })
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_tasks" {
  security_group_id            = aws_security_group.endpoints.id
  description                  = "Allow HTTPS from gateway tasks to interface endpoints only."
  referenced_security_group_id = aws_security_group.tasks.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443

  tags = merge(local.tags, { Name = "${local.name}-endpoints-from-tasks" })
}

resource "aws_vpc_endpoint" "extra" {
  for_each = local.extra_interface_services

  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${local.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = toset(var.private_subnet_ids)
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true

  tags = merge(local.tags, {
    Name = "${local.name}-${replace(each.value, ".", "-")}-endpoint"
  })
}
