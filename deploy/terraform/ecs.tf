resource "aws_ecs_cluster" "gateway" {
  name = "${local.name}-cluster"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  tags = merge(local.tags, { Name = "${local.name}-cluster" })
}

resource "aws_ecs_task_definition" "gateway" {
  family                   = "${local.name}-gateway"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = tostring(var.task_cpu)
  memory                   = tostring(var.task_memory)
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  container_definitions = jsonencode([
    {
      name                   = "gateway"
      image                  = "${aws_ecr_repository.gateway.repository_url}:${var.image_tag}"
      essential              = true
      user                   = "65532:65532"
      readonlyRootFilesystem = true
      privileged             = false

      portMappings = [
        {
          name          = "http"
          containerPort = 8080
          hostPort      = 8080
          protocol      = "tcp"
          appProtocol   = "http"
        },
        {
          name          = "metrics"
          containerPort = 9090
          hostPort      = 9090
          protocol      = "tcp"
        },
      ]

      environment = local.ecs_environment

      secrets = [
        {
          name      = "GATEWAY_DATABASE_URL"
          valueFrom = aws_secretsmanager_secret_version.database_url.secret_arn
        },
        {
          name      = "GATEWAY_JWT_PRIVATE_KEY"
          valueFrom = aws_secretsmanager_secret_version.jwt_private_key.secret_arn
        },
        {
          name      = "GATEWAY_TRACE_KEK"
          valueFrom = aws_secretsmanager_secret_version.trace_kek.secret_arn
        },
      ]

      linuxParameters = {
        initProcessEnabled = true
      }

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.gateway.name
          awslogs-region        = local.region
          awslogs-stream-prefix = "gateway"
          mode                  = "non-blocking"
          max-buffer-size       = "1m"
        }
      }
    },
  ])

  tags = merge(local.tags, { Name = "${local.name}-gateway" })
}

resource "aws_ecs_service" "gateway" {
  name                               = "${local.name}-gateway"
  cluster                            = aws_ecs_cluster.gateway.id
  task_definition                    = aws_ecs_task_definition.gateway.arn
  desired_count                      = var.desired_count
  launch_type                        = "FARGATE"
  platform_version                   = "LATEST"
  health_check_grace_period_seconds  = 30
  enable_execute_command             = false
  propagate_tags                     = "SERVICE"
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.tasks.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.gateway.arn
    container_name   = "gateway"
    container_port   = 8080
  }

  tags = merge(local.tags, { Name = "${local.name}-gateway" })

  depends_on = [
    aws_iam_role_policy.execution,
    aws_lb_listener.https,
  ]
}
