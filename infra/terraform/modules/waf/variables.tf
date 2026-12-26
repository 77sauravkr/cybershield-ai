variable "name" { type = string }
variable "load_balancer_arn" { type = string }
variable "log_retention_days" { type = number }
variable "kms_key_arn" { type = string }
variable "login_limit" {
  type    = number
  default = 300
}
variable "total_limit" {
  type    = number
  default = 20000
}
