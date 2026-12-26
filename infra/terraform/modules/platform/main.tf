# The whole platform for one environment. environments/staging and environments/production call this with their own sizes.
locals {
  name = "cybershield-${var.environment}"
}

module "storage" {
  source             = "../s3_kms"
  name               = local.name
  evidence_lock_days = var.evidence_lock_days
  object_lock_mode   = var.object_lock_mode
}

module "network" {
  source              = "../vpc"
  name                = local.name
  cidr                = var.vpc_cidr
  az_count            = var.az_count
  single_nat          = var.single_nat
  interface_endpoints = var.interface_endpoints
  agent_mtls_enabled  = var.agent_mtls_enabled
  log_retention_days  = var.log_retention_days
  kms_key_arn         = module.storage.kms_arns["data"]
}

module "database" {
  source             = "../rds_postgres"
  name               = local.name
  subnet_ids         = module.network.subnet_ids["data"]
  security_group_ids = [module.network.security_group_ids["data"]]
  kms_key_arn        = module.storage.kms_arns["data"]
  instance_class     = var.db_instance_class
  storage_gb         = var.db_storage_gb
  multi_az           = var.multi_az
  read_replica       = var.db_read_replica
  backup_days        = var.db_backup_days
  backup_copy_region = var.backup_copy_region
}

module "redis" {
  source             = "../redis"
  name               = local.name
  subnet_ids         = module.network.subnet_ids["data"]
  security_group_ids = [module.network.security_group_ids["data"]]
  kms_key_arn        = module.storage.kms_arns["data"]
  node_type          = var.redis_node_type
  replicas           = var.multi_az ? 1 : 0
  auth_token         = ephemeral.aws_secretsmanager_secret_version.redis_token.secret_string
  auth_token_version = var.secret_version
}

module "opensearch" {
  source             = "../opensearch"
  count              = var.opensearch_enabled ? 1 : 0
  name               = local.name
  subnet_ids         = module.network.subnet_ids["data"]
  security_group_ids = [module.network.security_group_ids["data"]]
  kms_key_arn        = module.storage.kms_arns["data"]
  instance_type      = var.opensearch_instance_type
  instance_count     = var.multi_az ? 2 : 1
  volume_gb          = 100
  log_retention_days = var.log_retention_days
  password           = var.opensearch_password
}

module "services" {
  source                      = "../ecs_fargate"
  name                        = local.name
  environment                 = var.environment
  domain_name                 = var.domain_name
  certificate_arn             = aws_acm_certificate_validation.this.certificate_arn
  vpc_id                      = module.network.vpc_id
  subnet_ids                  = module.network.subnet_ids
  security_group_ids          = module.network.security_group_ids
  kms_arns                    = module.storage.kms_arns
  buckets                     = module.storage.buckets
  image_tag                   = var.image_tag
  agent_mtls_enabled          = var.agent_mtls_enabled
  sizes                       = var.sizes
  log_retention_days          = var.log_retention_days
  log_router_image            = var.log_router_image
  protect                     = true
  github_repository           = var.github_repository
  create_github_oidc_provider = var.create_github_oidc_provider
  registry_reader_accounts    = var.registry_reader_accounts
  source_registry_account     = var.source_registry_account
  secret_arns                 = [for k in ["database", "redis-url", "jwt", "integrations"] : aws_secretsmanager_secret.this[k].arn]
  secrets = merge(
    {
      DATABASE_URL        = aws_secretsmanager_secret.this["database"].arn
      REDIS_URL           = aws_secretsmanager_secret.this["redis-url"].arn
      JWT_PRIVATE_KEY_PEM = "${aws_secretsmanager_secret.this["jwt"].arn}:private::"
      JWT_PUBLIC_KEY_PEM  = "${aws_secretsmanager_secret.this["jwt"].arn}:public::"
    },
    { for k in local.integration_keys : k => "${aws_secretsmanager_secret.this["integrations"].arn}:${k}::" }
  )
  migration_secrets = {
    DATABASE_MIGRATION_URL = aws_secretsmanager_secret.this["database-owner"].arn
    DB_ADMIN_JSON          = module.database.admin_secret_arn
  }
  env = merge(
    {
      APP_ENV             = var.environment
      LOG_LEVEL           = "INFO"
      API_BASE_URL        = "https://${var.domain_name}"
      FRONTEND_ORIGIN     = "https://${var.domain_name}"
      TRUSTED_PROXY_COUNT = "1" # the load balancer
      PGSSLROOTCERT       = "/etc/ssl/rds-ca-bundle.pem"
      KMS_PROVIDER        = "aws"
      KMS_ENVELOPE_KEY_ID = module.storage.kms_arns["envelope"]
      STORAGE_BACKEND     = "s3"
      S3_REGION           = data.aws_region.this.region
      S3_BUCKET_EVIDENCE  = module.storage.buckets["evidence"].id
      S3_BUCKET_REPORTS   = module.storage.buckets["reports"].id
      S3_BUCKET_ML_MODELS = module.storage.buckets["ml-models"].id
      S3_OBJECT_LOCK_DAYS = var.object_lock_mode == "COMPLIANCE" ? tostring(var.evidence_lock_days) : "0" # the bucket's own default applies
      EMAIL_BACKEND       = "smtp"
      EMAIL_FROM          = var.email_from
      SMTP_HOST           = var.smtp_host
      SMTP_PORT           = "587"
      SMTP_STARTTLS       = "true"
    },
    var.opensearch_enabled ? { OPENSEARCH_ENABLED = "true", OPENSEARCH_URL = module.opensearch[0].url, OPENSEARCH_USERNAME = "cybershield" } : {},
    var.extra_env,
  )
}

module "waf" {
  source             = "../waf"
  name               = local.name
  load_balancer_arn  = module.services.load_balancer.arn
  log_retention_days = var.log_retention_days
  kms_key_arn        = module.storage.kms_arns["data"]
}

module "observability" {
  source               = "../observability"
  name                 = local.name
  environment          = var.environment
  kms_key_arn          = module.storage.kms_arns["data"]
  load_balancer_suffix = module.services.load_balancer.suffix
  db_identifier        = module.database.identifier
  redis_id             = module.redis.id
  api_error_alarm      = module.services.api_error_alarm
  max_db_connections   = var.max_db_connections
  alarm_emails         = var.alarm_emails
  monthly_budget_usd   = var.monthly_budget_usd
  pager_enabled        = var.pager_enabled
  pager_url            = var.pager_url
}

data "aws_region" "this" {}

resource "aws_acm_certificate" "this" {
  domain_name       = var.domain_name
  validation_method = "DNS"
  lifecycle { create_before_destroy = true }
}

resource "aws_route53_record" "validation" {
  zone_id = var.route53_zone_id
  name    = one(aws_acm_certificate.this.domain_validation_options).resource_record_name
  type    = one(aws_acm_certificate.this.domain_validation_options).resource_record_type
  records = [one(aws_acm_certificate.this.domain_validation_options).resource_record_value]
  ttl     = 300
}

resource "aws_acm_certificate_validation" "this" {
  certificate_arn         = aws_acm_certificate.this.arn
  validation_record_fqdns = [aws_route53_record.validation.fqdn]
}

resource "aws_route53_record" "app" {
  zone_id = var.route53_zone_id
  name    = var.domain_name
  type    = "A"
  alias {
    name                   = module.services.load_balancer.dns
    zone_id                = module.services.load_balancer.zone_id
    evaluate_target_health = true
  }
}
