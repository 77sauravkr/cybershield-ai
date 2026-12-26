variable "name" { type = string }
variable "evidence_lock_days" { type = number }
variable "object_lock_mode" {
  type = string
  validation {
    condition     = contains(["COMPLIANCE", "GOVERNANCE"], var.object_lock_mode)
    error_message = "Use COMPLIANCE or GOVERNANCE."
  }
}
