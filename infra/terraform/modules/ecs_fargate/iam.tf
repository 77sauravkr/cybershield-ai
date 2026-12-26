data "aws_iam_policy_document" "tasks_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
  }
}

# Used by ECS itself to start a task: pull the image and read its secrets. Jobs alone may read the database owner's.
resource "aws_iam_role" "execution" {
  for_each           = toset(["services", "jobs"])
  name               = "${var.name}-start-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.tasks_trust.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  for_each   = aws_iam_role.execution
  role       = each.value.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy" "execution" {
  for_each = aws_iam_role.execution
  role     = each.value.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = concat(var.secret_arns, each.key == "jobs" ? distinct([for v in values(var.migration_secrets) : join(":", slice(split(":", v), 0, 7))]) : []) },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = var.kms_arns["data"], Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${local.region}.amazonaws.com" } } },
    ]
  })
}

# Used by the application while it runs. Each group gets only what its own jobs need.
resource "aws_iam_role" "task" {
  for_each           = toset(["api", "frontend", "worker", "scanner"])
  name               = "${var.name}-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.tasks_trust.json
}

locals {
  logs_policy = [
    { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], Resource = "${aws_cloudwatch_log_group.app.arn}:*" },
    { Effect = "Allow", Action = "s3:GetObject", Resource = "${var.buckets["config"].arn}/*" },
    { Effect = "Allow", Action = "s3:GetBucketLocation", Resource = var.buckets["config"].arn },
  ]
  files_policy = [
    { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:PutObjectRetention"], Resource = "${var.buckets["evidence"].arn}/*" },
    { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "${var.buckets["reports"].arn}/*" },
    { Effect = "Allow", Action = "s3:GetObject", Resource = "${var.buckets["ml-models"].arn}/*" },
    { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = values(var.kms_arns) },
  ]
  # Customers' own AWS accounts, read through a role they create for us. Never this account, and never without the external id.
  customers_policy = [{
    Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::*:role/*"
    Condition = {
      StringNotEquals = { "aws:ResourceAccount" = local.account }
      Null            = { "sts:ExternalId" = "false" }
    }
  }]
  task_policies = {
    api      = concat(local.logs_policy, local.files_policy, local.customers_policy)
    frontend = local.logs_policy
    worker   = concat(local.logs_policy, local.files_policy)
    scanner  = concat(local.logs_policy, local.files_policy, local.customers_policy)
  }
}

resource "aws_iam_role_policy" "task" {
  for_each = aws_iam_role.task
  role     = each.value.id
  policy   = jsonencode({ Version = "2012-10-17", Statement = local.task_policies[each.key] })
}

resource "aws_iam_role_policy" "config_key" {
  for_each = { frontend = 1 }
  role     = aws_iam_role.task[each.key].id
  policy   = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "kms:Decrypt", Resource = var.kms_arns["data"], Condition = { StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" } } }] })
}

resource "aws_iam_role" "traffic" {
  name = "${var.name}-traffic-shift"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ecs.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy_attachment" "traffic" {
  role       = aws_iam_role.traffic.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonECSInfrastructureRolePolicyForLoadBalancers"
}

# GitHub Actions signs in with short-lived tokens; no AWS keys are stored in GitHub. Only this environment's approved jobs match.
resource "aws_iam_openid_connect_provider" "github" {
  count          = var.github_repository != "" && var.create_github_oidc_provider ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "deploy" {
  count = var.github_repository == "" ? 0 : 1
  name  = "${var.name}-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::${local.account}:oidc-provider/token.actions.githubusercontent.com" }
      Condition = { StringEquals = {
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:${var.github_repository}:environment:${var.environment}"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "deploy" {
  count = length(aws_iam_role.deploy)
  role  = aws_iam_role.deploy[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(var.source_registry_account == "" ? [] : [
      { Effect = "Allow", Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages"], Resource = "arn:aws:ecr:${local.region}:${var.source_registry_account}:repository/cybershield-*" },
      ], [
      { Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload", "ecr:DescribeImages", "ecr:GetDownloadUrlForLayer", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart"], Resource = [for r in aws_ecr_repository.this : r.arn] },
      { Effect = "Allow", Action = ["ecs:DescribeTaskDefinition", "ecs:RegisterTaskDefinition", "ecs:TagResource"], Resource = "*" }, # these calls accept no narrower scope
      { Effect = "Allow", Action = ["ecs:DescribeServices", "ecs:UpdateService", "ecs:DescribeServiceDeployments", "ecs:ListServiceDeployments", "ecs:StopServiceDeployment"], Resource = ["arn:aws:ecs:${local.region}:${local.account}:service/${var.name}/*", "arn:aws:ecs:${local.region}:${local.account}:service-deployment/${var.name}/*"] },
      { Effect = "Allow", Action = "ecs:RunTask", Resource = "arn:aws:ecs:${local.region}:${local.account}:task-definition/${var.name}-migrate:*", Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.this.arn } } },
      { Effect = "Allow", Action = ["ecs:DescribeTasks", "ecs:StopTask"], Resource = "arn:aws:ecs:${local.region}:${local.account}:task/${var.name}/*" },
      { Effect = "Allow", Action = "iam:PassRole", Resource = concat([for r in aws_iam_role.task : r.arn], [for r in aws_iam_role.execution : r.arn]), Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } } },
      { Effect = "Allow", Action = "iam:PassRole", Resource = aws_iam_role.traffic.arn, Condition = { StringEquals = { "iam:PassedToService" = "ecs.amazonaws.com" } } },
    ])
  })
}
