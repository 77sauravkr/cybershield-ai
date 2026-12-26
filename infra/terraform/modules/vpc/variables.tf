variable "name" { type = string }
variable "cidr" { type = string }
variable "az_count" {
  type = number
  validation {
    condition     = var.az_count >= 2 && var.az_count <= 3
    error_message = "Use two or three availability zones."
  }
}
variable "single_nat" {
  description = "One shared NAT gateway for the app tier. Cheaper, but one zone's failure stops outbound traffic."
  type        = bool
}
variable "interface_endpoints" { type = list(string) }
variable "log_retention_days" { type = number }
variable "kms_key_arn" { type = string }
variable "agent_mtls_enabled" {
  description = "Opens port 8443, where private-network scanner agents connect with a client certificate."
  type        = bool
  default     = false
}
