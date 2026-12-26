terraform {
  required_version = ">= 1.11"
  # State holds resource details, so it lives in an encrypted, versioned bucket made once by hand (docs/runbooks/first-deploy.md).
  #   terraform init -backend-config=backend.hcl
  backend "s3" {
    key          = "cybershield/staging.tfstate"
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
  default_tags { tags = { Application = "cybershield-ai", Environment = "staging", ManagedBy = "terraform" } }
}

module "platform" {
  source                      = "../../modules/platform"
  environment                 = "staging"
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
  vpc_cidr                    = "10.30.0.0/16"
  az_count                    = 2
  single_nat                  = true
  multi_az                    = false
  db_instance_class           = "db.t4g.medium"
  db_storage_gb               = 50
  db_backup_days              = 7
  max_db_connections          = 300
  redis_node_type             = "cache.t4g.small"
  evidence_lock_days          = 1
  object_lock_mode            = "GOVERNANCE"
  sizes = {
    api            = { cpu = 512, memory = 2048, min = 1, max = 3 }
    frontend       = { cpu = 256, memory = 512, min = 1, max = 1 }
    worker-ingest  = { cpu = 512, memory = 2048, min = 1, max = 3 }
    worker-ml      = { cpu = 1024, memory = 3072, min = 1, max = 2 }
    worker-scanner = { cpu = 1024, memory = 4096, min = 1, max = 1 }
    beat           = { cpu = 256, memory = 1024, min = 1, max = 1 }
  }
}
