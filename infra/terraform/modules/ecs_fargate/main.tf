data "aws_caller_identity" "this" {}
data "aws_region" "this" {}

locals {
  account = data.aws_caller_identity.this.account_id
  region  = data.aws_region.this.region
  images  = { for k, r in aws_ecr_repository.this : k => "${r.repository_url}:${var.image_tag}" }
  celery  = ["celery", "-A", "app.workers.celery_app"]
  services = {
    api            = { image = "backend", group = "api", tier = "app", port = 8000, command = null, health = ["CMD", "python", "-c", "import urllib.request as u; u.urlopen('http://localhost:8000/api/v1/live', timeout=3)"] }
    frontend       = { image = "frontend", group = "frontend", tier = "app", port = 8080, command = null, health = ["CMD-SHELL", "wget -qO- http://127.0.0.1:8080/healthz || exit 1"] }
    worker-ingest  = { image = "backend", group = "worker", tier = "app", port = null, command = ["python", "-m", "app.workers.ingest"], health = null }
    worker-ml      = { image = "backend", group = "worker", tier = "app", port = null, command = concat(local.celery, ["worker", "-Q", "correlator,reports,notifications,ml", "-c", "4", "-l", "warning"]), health = null }
    worker-scanner = { image = "scanner", group = "scanner", tier = "scanner", port = null, command = concat(local.celery, ["worker", "-Q", "scans", "-c", "2", "-l", "warning"]), health = null }
    beat           = { image = "backend", group = "worker", tier = "app", port = null, command = concat(local.celery, ["beat", "-s", "/tmp/celerybeat", "-l", "warning"]), health = null }
  }
  jobs = {
    db-setup = ["python", "-m", "app.cli", "db-roles"]
    migrate  = ["sh", "-c", "alembic upgrade head && python -m app.cli bootstrap"]
  }
  web         = { for k, s in local.services : k => s if s.port != null }
  targets     = { for k, port in merge({ for k, s in local.web : k => s.port }, var.agent_mtls_enabled ? { agents = 8000 } : {}) : k => { port = port } }
  tasks       = merge(local.services, { for k, c in local.jobs : k => { image = "backend", group = "worker", tier = "app", port = null, command = c, health = null } })
  backend_env = [for k, v in var.env : { name = k, value = v }]
}

resource "aws_ecr_repository" "this" {
  for_each             = toset(["backend", "scanner", "frontend", "agent"])
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = var.kms_arns["data"]
  }
}

resource "aws_ecr_lifecycle_policy" "this" {
  for_each   = aws_ecr_repository.this
  repository = each.value.name
  policy = jsonencode({ rules = [{
    rulePriority = 1, description = "Keep the last 50 builds", action = { type = "expire" }
    selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 50 }
  }] })
}

# Lets the production account pull the images that staging built and tested.
resource "aws_ecr_repository_policy" "readers" {
  for_each   = length(var.registry_reader_accounts) == 0 ? {} : aws_ecr_repository.this
  repository = each.value.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = [for a in var.registry_reader_accounts : "arn:aws:iam::${a}:root"] }, Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"] }]
  })
}

resource "aws_ecs_cluster" "this" {
  name = var.name
  setting {
    name  = "containerInsights"
    value = "enhanced"
  }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/${var.name}/app"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_arns["data"]
}

resource "aws_cloudwatch_log_group" "router" {
  name              = "/${var.name}/log-router"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_arns["data"]
}

resource "aws_s3_object" "fluent_bit" {
  bucket = var.buckets["config"].id
  key    = "fluent-bit.conf"
  source = "${path.module}/fluent-bit.conf"
  # A new file changes the version id, which changes the task definition below, which restarts tasks on the next deploy.
  source_hash = filemd5("${path.module}/fluent-bit.conf")
}

resource "aws_ecs_task_definition" "this" {
  for_each                 = local.tasks
  family                   = "${var.name}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = lookup(var.sizes, each.key, var.sizes["worker-ml"]).cpu
  memory                   = lookup(var.sizes, each.key, var.sizes["worker-ml"]).memory
  execution_role_arn       = aws_iam_role.execution[contains(keys(local.jobs), each.key) ? "jobs" : "services"].arn
  task_role_arn            = aws_iam_role.task[each.value.group].arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  dynamic "volume" {
    for_each = each.key == "frontend" ? [] : ["tmp", "keys", "var"]
    content { name = volume.value }
  }

  container_definitions = jsonencode([
    {
      name                   = "app"
      image                  = local.images[each.value.image]
      essential              = true
      command                = each.value.command
      readonlyRootFilesystem = each.key != "frontend"
      portMappings           = each.value.port == null ? [] : [{ containerPort = each.value.port, protocol = "tcp" }]
      healthCheck            = each.value.health == null ? null : { command = each.value.health, interval = 15, timeout = 5, retries = 3, startPeriod = 30 }
      stopTimeout            = 60
      linuxParameters        = { initProcessEnabled = true, capabilities = { drop = ["ALL"], add = [] } }
      environment            = each.key == "frontend" ? [{ name = "API_UPSTREAM", value = "127.0.0.1:9" }] : local.backend_env # the load balancer sends /api straight to the API
      secrets = each.key == "frontend" ? [] : [
        for k, v in merge(var.secrets, contains(keys(local.jobs), each.key) ? var.migration_secrets : {}) : { name = k, valueFrom = v }
      ]
      mountPoints = each.key == "frontend" ? [] : [
        { sourceVolume = "tmp", containerPath = "/tmp" }, { sourceVolume = "keys", containerPath = "/run/cybershield" }, { sourceVolume = "var", containerPath = "/srv/var" }
      ]
      dependsOn        = [{ containerName = "log-router", condition = "START" }]
      logConfiguration = { logDriver = "awsfirelens" }
    },
    {
      name                  = "log-router"
      image                 = var.log_router_image
      essential             = true
      memoryReservation     = 64
      user                  = "0"
      firelensConfiguration = { type = "fluentbit", options = { enable-ecs-log-metadata = "false" } }
      environment = [
        { name = "aws_fluent_bit_init_s3_1", value = aws_s3_object.fluent_bit.arn },
        { name = "CONFIG_VERSION", value = aws_s3_object.fluent_bit.source_hash },
        { name = "LOG_REGION", value = local.region },
        { name = "LOG_GROUP", value = aws_cloudwatch_log_group.app.name },
        { name = "SERVICE", value = each.key },
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options   = { awslogs-group = aws_cloudwatch_log_group.router.name, awslogs-region = local.region, awslogs-stream-prefix = each.key }
      }
    },
  ])
}

resource "aws_ecs_service" "this" {
  for_each                          = local.services
  name                              = each.key
  cluster                           = aws_ecs_cluster.this.id
  task_definition                   = aws_ecs_task_definition.this[each.key].arn
  desired_count                     = var.sizes[each.key].min
  launch_type                       = "FARGATE"
  availability_zone_rebalancing     = each.key == "beat" ? "DISABLED" : "ENABLED"
  health_check_grace_period_seconds = each.value.port == null ? null : 60
  propagate_tags                    = "SERVICE"
  enable_ecs_managed_tags           = true
  # Exactly one scheduler: stop the old one before starting the new one.
  deployment_minimum_healthy_percent = each.key == "beat" ? 0 : 100
  deployment_maximum_percent         = each.key == "beat" ? 100 : 200

  network_configuration {
    subnets          = var.subnet_ids[each.value.tier]
    security_groups  = [var.security_group_ids[each.value.group]]
    assign_public_ip = false
  }

  # Web services run old and new side by side. The old version stays up while the new one bakes, so rollback is a traffic switch.
  deployment_configuration {
    strategy             = each.value.port == null ? "ROLLING" : "BLUE_GREEN"
    bake_time_in_minutes = each.value.port == null ? null : 10
  }

  dynamic "deployment_circuit_breaker" {
    for_each = each.value.port == null ? [1] : []
    content {
      enable   = true
      rollback = true
    }
  }

  dynamic "alarms" {
    for_each = each.key == "api" ? [1] : []
    content {
      alarm_names = [aws_cloudwatch_metric_alarm.api_errors.alarm_name]
      enable      = true
      rollback    = true
    }
  }

  dynamic "load_balancer" {
    for_each = each.value.port == null ? [] : [1]
    content {
      container_name   = "app"
      container_port   = each.value.port
      target_group_arn = aws_lb_target_group.this["${each.key}-blue"].arn
      advanced_configuration {
        alternate_target_group_arn = aws_lb_target_group.this["${each.key}-green"].arn
        production_listener_rule   = aws_lb_listener_rule.this[each.key].arn
        role_arn                   = aws_iam_role.traffic.arn
      }
    }
  }

  dynamic "load_balancer" {
    for_each = each.key == "api" && var.agent_mtls_enabled ? [1] : []
    content {
      container_name   = "app"
      container_port   = each.value.port
      target_group_arn = aws_lb_target_group.this["agents-blue"].arn
      advanced_configuration {
        alternate_target_group_arn = aws_lb_target_group.this["agents-green"].arn
        production_listener_rule   = aws_lb_listener_rule.agents[0].arn
        role_arn                   = aws_iam_role.traffic.arn
      }
    }
  }

  # Deploys (scripts/deploy_ecs.py) choose the image; autoscaling chooses the count.
  lifecycle { ignore_changes = [task_definition, desired_count] }
  depends_on = [aws_iam_role_policy_attachment.traffic, aws_iam_role_policy.execution]
}
