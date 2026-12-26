terraform {
  required_version = ">= 1.11"
  # State holds resource details, so it lives in an encrypted, versioned bucket made once by hand (docs/runbooks/first-deploy.md).
  #   terraform init -backend-config=backend.hcl
  backend "s3" {
    key          = "cybershield/production.tfstate"
    region       = "ap-south-1"
    encrypt      = true
    use_lockfile = true
  }
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.60"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.1"
    }
  }
}

provider "aws" {
  region = "ap-south-1" # Mumbai: customer data stays in India
  default_tags { tags = { Application = "cybershield-ai", Environment = "production", ManagedBy = "terraform" } }
}

module "platform" {
  source                      = "../../modules/platform"
  environment                 = "production"
  domain_name                 = var.domain_name
  route53_zone_id             = var.route53_zone_id
  email_from                  = var.email_from
  alarm_emails                = var.alarm_emails
  monthly_budget_usd          = var.monthly_budget_usd
  pager_enabled               = var.pager_enabled
  pager_url                   = var.pager_url
  github_repository           = var.github_repository
  create_github_oidc_provider = var.create_github_oidc_provider
  agent_mtls_enabled          = var.agent_mtls_enabled
  secret_version              = var.secret_version
  registry_reader_accounts    = var.registry_reader_accounts
  source_registry_account     = var.source_registry_account
  vpc_cidr                    = "10.40.0.0/16"
  az_count                    = 2
  single_nat                  = false
  multi_az                    = true
  interface_endpoints         = ["secretsmanager", "kms", "logs", "ecr.api", "ecr.dkr", "sts"]
  db_instance_class           = "db.r7g.large"
  db_storage_gb               = 200
  db_read_replica             = false # turn on when dashboards and reports slow the primary
  max_db_connections          = 1300
  redis_node_type             = "cache.r7g.large"
  evidence_lock_days          = 180
  object_lock_mode            = "COMPLIANCE"
  sizes = {
    api            = { cpu = 1024, memory = 2048, min = 2, max = 10 }
    frontend       = { cpu = 256, memory = 512, min = 2, max = 4 }
    worker-ingest  = { cpu = 1024, memory = 2048, min = 2, max = 12 }
    worker-ml      = { cpu = 2048, memory = 4096, min = 2, max = 6 }
    worker-scanner = { cpu = 1024, memory = 4096, min = 1, max = 5 }
    beat           = { cpu = 256, memory = 1024, min = 1, max = 1 }
  }
}
