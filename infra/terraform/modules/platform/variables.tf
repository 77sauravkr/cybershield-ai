variable "environment" {
  type = string
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "Use staging or production."
  }
}
variable "domain_name" {
  description = "Address people open, such as app.example.com."
  type        = string
}
variable "route53_zone_id" { type = string }
variable "email_from" { type = string }
variable "smtp_host" {
  type    = string
  default = "email-smtp.ap-south-1.amazonaws.com"
}
variable "vpc_cidr" { type = string }
variable "az_count" { type = number }
variable "single_nat" { type = bool }
variable "multi_az" { type = bool }
variable "interface_endpoints" {
  type    = list(string)
  default = []
}
variable "db_instance_class" { type = string }
variable "db_storage_gb" { type = number }
variable "db_read_replica" {
  type    = bool
  default = false
}
variable "db_backup_days" {
  type    = number
  default = 35
}
variable "max_db_connections" {
  description = "Alarm level; about 80% of what the instance class allows."
  type        = number
}
variable "backup_copy_region" {
  description = "Second region for database backups. Leave empty until counsel approves copies outside India."
  type        = string
  default     = ""
}
variable "redis_node_type" { type = string }
variable "opensearch_enabled" {
  type    = bool
  default = false
}
variable "opensearch_instance_type" {
  type    = string
  default = "r7g.large.search"
}
variable "opensearch_password" {
  type      = string
  sensitive = true
  default   = null
}
variable "sizes" { type = map(object({ cpu = number, memory = number, min = number, max = number })) }
variable "image_tag" {
  description = "Images for the first run. Later deploys pick their own."
  type        = string
  default     = "bootstrap"
}
variable "log_router_image" {
  type    = string
  default = "public.ecr.aws/aws-observability/aws-for-fluent-bit:init-latest"
}
variable "log_retention_days" {
  description = "CERT-In asks for 180 days of logs kept in India."
  type        = number
  default     = 400
  validation {
    condition     = var.log_retention_days >= 180
    error_message = "Keep logs for at least 180 days."
  }
}
variable "evidence_lock_days" { type = number }
variable "object_lock_mode" { type = string }
variable "secret_version" {
  type    = number
  default = 1
}
variable "extra_env" {
  type    = map(string)
  default = {}
}
variable "alarm_emails" {
  type    = list(string)
  default = []
}
variable "pager_enabled" {
  type    = bool
  default = false
}
variable "pager_url" {
  type      = string
  sensitive = true
  default   = null
}
variable "github_repository" {
  type    = string
  default = ""
}
variable "create_github_oidc_provider" {
  type    = bool
  default = true
}
variable "registry_reader_accounts" {
  description = "AWS account ids that may pull this environment's images (staging lists production)."
  type        = list(string)
  default     = []
}
variable "source_registry_account" {
  description = "AWS account id whose images this environment copies (production names staging). Empty means none."
  type        = string
  default     = ""
}
variable "agent_mtls_enabled" {
  description = "Opens port 8443, where private-network scanner agents connect with a client certificate."
  type        = bool
  default     = false
}

variable "monthly_budget_usd" {
  type        = number
  default     = 0
  description = "Email a warning when the AWS account nears this monthly cost. 0 turns it off."
}
