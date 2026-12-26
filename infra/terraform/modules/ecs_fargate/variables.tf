variable "name" { type = string }
variable "environment" { type = string }
variable "domain_name" { type = string }
variable "certificate_arn" { type = string }
variable "vpc_id" { type = string }
variable "subnet_ids" { type = map(list(string)) }
variable "security_group_ids" { type = map(string) }
variable "kms_arns" { type = map(string) }
variable "buckets" { type = map(object({ id = string, arn = string })) }
variable "env" {
  description = "Plain settings shared by every backend task."
  type        = map(string)
}
variable "secrets" {
  description = "Setting name to Secrets Manager reference, shared by every backend task."
  type        = map(string)
}
variable "migration_secrets" {
  description = "Owner-level database access. Only the one-off migration task receives it."
  type        = map(string)
}
variable "secret_arns" {
  description = "Secrets that tasks may read when they start."
  type        = list(string)
}
variable "image_tag" { type = string }
variable "sizes" {
  description = "CPU units, memory in MB and task limits for each service."
  type        = map(object({ cpu = number, memory = number, min = number, max = number }))
}
variable "log_retention_days" { type = number }
variable "log_router_image" { type = string }
variable "protect" { type = bool }
variable "github_repository" {
  description = "owner/name of the repository allowed to deploy. Empty means no deploy role."
  type        = string
}
variable "create_github_oidc_provider" {
  description = "An AWS account can hold only one GitHub identity provider; set false when it already exists."
  type        = bool
}
variable "registry_reader_accounts" {
  description = "AWS account ids that may pull this environment's images (staging lists production)."
  type        = list(string)
}
variable "source_registry_account" {
  description = "AWS account id whose images this environment copies (production names staging). Empty means none."
  type        = string
}
variable "agent_mtls_enabled" {
  description = "Opens port 8443, where private-network scanner agents connect with a client certificate."
  type        = bool
  default     = false
}
