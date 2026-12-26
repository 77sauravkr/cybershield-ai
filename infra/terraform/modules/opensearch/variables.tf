variable "name" { type = string }
variable "subnet_ids" { type = list(string) }
variable "security_group_ids" { type = list(string) }
variable "kms_key_arn" { type = string }
variable "instance_type" { type = string }
variable "instance_count" { type = number }
variable "volume_gb" { type = number }
variable "log_retention_days" { type = number }
variable "password" {
  description = "OpenSearch has no write-only password field, so this one is kept in the encrypted Terraform state."
  type        = string
  sensitive   = true
}
