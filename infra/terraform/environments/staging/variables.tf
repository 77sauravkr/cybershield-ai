variable "domain_name" { type = string }
variable "route53_zone_id" { type = string }
variable "email_from" { type = string }
variable "alarm_emails" {
  type    = list(string)
  default = []
}
variable "pager_enabled" {
  type    = bool
  default = false
}
variable "pager_url" {
  description = "PagerDuty integration address. Pass it as TF_VAR_pager_url, not in a file."
  type        = string
  sensitive   = true
  default     = null
}
variable "github_repository" {
  type    = string
  default = ""
}
variable "create_github_oidc_provider" {
  type    = bool
  default = true
}
variable "secret_version" {
  type    = number
  default = 1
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
