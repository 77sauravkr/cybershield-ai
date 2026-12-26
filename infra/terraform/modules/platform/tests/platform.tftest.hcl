# Runs without an AWS account: `terraform test` in modules/platform. Checks the rules that must never regress.
mock_provider "aws" {
  source = "./tests/aws"
}
mock_provider "tls" {}

variables {
  environment              = "production"
  domain_name              = "app.example.com"
  route53_zone_id          = "Z0000000"
  email_from               = "no-reply@example.com"
  vpc_cidr                 = "10.40.0.0/16"
  az_count                 = 2
  single_nat               = false
  multi_az                 = true
  db_instance_class        = "db.r7g.large"
  db_storage_gb            = 200
  max_db_connections       = 700
  redis_node_type          = "cache.r7g.large"
  evidence_lock_days       = 180
  object_lock_mode         = "COMPLIANCE"
  github_repository        = "org/repo"
  registry_reader_accounts = ["222222222222"]
  source_registry_account  = "333333333333"
  opensearch_enabled       = true
  agent_mtls_enabled       = true
  opensearch_password      = "Not-A-Real-One-1"
  alarm_emails             = ["a@example.com"]
  monthly_budget_usd       = 100
  pager_enabled            = true
  pager_url                = "https://events.example.com/x"
  sizes = {
    api            = { cpu = 1024, memory = 2048, min = 2, max = 10 }
    frontend       = { cpu = 256, memory = 512, min = 2, max = 4 }
    worker-ingest  = { cpu = 1024, memory = 2048, min = 2, max = 12 }
    worker-ml      = { cpu = 1024, memory = 2048, min = 2, max = 6 }
    worker-scanner = { cpu = 1024, memory = 4096, min = 1, max = 5 }
    beat           = { cpu = 256, memory = 1024, min = 1, max = 1 }
  }
}

run "data_is_private_and_encrypted" {
  command = plan
  module { source = "../rds_postgres" }
  variables {
    name               = "t"
    subnet_ids         = ["a", "b"]
    security_group_ids = ["sg"]
    kms_key_arn        = "arn:aws:kms:ap-south-1:111122223333:key/x"
    instance_class     = "db.r7g.large"
    storage_gb         = 100
    read_replica       = false
    backup_days        = 35
    backup_copy_region = ""
  }
  assert {
    condition     = aws_db_instance.this.storage_encrypted && !aws_db_instance.this.publicly_accessible && aws_db_instance.this.multi_az && aws_db_instance.this.deletion_protection
    error_message = "The database must be encrypted, private, in two zones and protected from deletion."
  }
  assert {
    condition     = length(aws_db_instance_automated_backups_replication.this) == 0
    error_message = "Backups must stay in India unless a region is set on purpose."
  }
}

# "Applies" against the stand-in provider: nothing is created anywhere, but every value in the plan gets worked out.
run "tasks_are_locked_down" {
  command = apply
  assert {
    condition     = output.url == "https://app.example.com"
    error_message = "Unexpected address."
  }
  assert {
    condition = alltrue([
      for name, json in output.container_definitions : name == "frontend" || jsondecode(json)[0].readonlyRootFilesystem
    ])
    error_message = "Backend containers must not be able to change their own files."
  }
  assert {
    condition = alltrue([
      for name, json in output.container_definitions :
      contains(["migrate", "db-setup"], name) || !strcontains(json, "DATABASE_MIGRATION_URL") && !strcontains(json, "DB_ADMIN_JSON")
    ])
    error_message = "Only the one-off jobs may hold the database owner's login."
  }
  assert {
    condition = alltrue([
      for json in values(output.container_definitions) : alltrue([for e in jsondecode(json)[0].environment : !can(regex("PASSWORD|_KEY$|TOKEN|DATABASE_URL|REDIS_URL", e.name))])
    ])
    error_message = "Secrets must come from Secrets Manager, never as plain settings."
  }
}

run "short_log_retention_is_refused" {
  command = plan
  variables { log_retention_days = 90 }
  expect_failures = [var.log_retention_days]
}
