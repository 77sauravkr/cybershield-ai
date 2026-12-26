variable "name" { type = string }
variable "environment" { type = string }
variable "kms_key_arn" { type = string }
variable "load_balancer_suffix" { type = string }
variable "db_identifier" { type = string }
variable "redis_id" { type = string }
variable "api_error_alarm" { type = string }
variable "max_db_connections" { type = number }
variable "alarm_emails" { type = list(string) }
variable "pager_enabled" { type = bool }
variable "pager_url" {
  type      = string
  sensitive = true
}

variable "monthly_budget_usd" {
  type        = number
  default     = 0
  description = "Email a warning when the AWS account nears this monthly cost. 0 turns it off."
}
