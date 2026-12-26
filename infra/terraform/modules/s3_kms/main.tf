data "aws_caller_identity" "this" {}
data "aws_region" "this" {}

locals {
  account = data.aws_caller_identity.this.account_id
  region  = data.aws_region.this.region
  buckets = toset(["evidence", "reports", "ml-models", "config", "access-logs"])
  # Load balancer logs can only use S3-managed keys.
  cmk_buckets = toset(["evidence", "reports", "ml-models", "config"])
}

# One key for data at rest, one for the application's own envelope encryption. Losing access to one does not expose the other.
resource "aws_kms_key" "this" {
  for_each                = { data = "Storage, database, cache, logs and secrets", envelope = "Second layer for connector credentials and authenticator secrets" }
  description             = "${var.name}: ${each.value}"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{ Sid = "Account", Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account}:root" }, Action = "kms:*", Resource = "*" }],
      each.key == "data" ? [
        {
          Sid       = "Logs", Effect = "Allow", Principal = { Service = "logs.${local.region}.amazonaws.com" }
          Action    = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"], Resource = "*"
          Condition = { ArnLike = { "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${local.region}:${local.account}:log-group:*" } }
        },
        { Sid = "Alarms", Effect = "Allow", Principal = { Service = "cloudwatch.amazonaws.com" }, Action = ["kms:Decrypt", "kms:GenerateDataKey*"], Resource = "*", Condition = { StringEquals = { "aws:SourceAccount" = local.account } } },
      ] : []
    )
  })
}

resource "aws_kms_alias" "this" {
  for_each      = aws_kms_key.this
  name          = "alias/${var.name}-${each.key}"
  target_key_id = each.value.key_id
}

resource "aws_s3_bucket" "this" {
  for_each            = local.buckets
  bucket              = "${var.name}-${each.key}-${local.account}"
  object_lock_enabled = each.key == "evidence"
  lifecycle { prevent_destroy = true }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each                = aws_s3_bucket.this
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  rule {
    bucket_key_enabled = contains(local.cmk_buckets, each.key)
    apply_server_side_encryption_by_default {
      sse_algorithm     = contains(local.cmk_buckets, each.key) ? "aws:kms" : "AES256"
      kms_master_key_id = contains(local.cmk_buckets, each.key) ? aws_kms_key.this["data"].arn : null
    }
  }
}

# Evidence cannot be changed or deleted before this many days, not even by an administrator.
resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.this["evidence"].id
  rule {
    default_retention {
      mode = var.object_lock_mode
      days = var.evidence_lock_days
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  for_each = { reports = 400, access-logs = 400, evidence = 0, ml-models = 0, config = 0 }
  bucket   = aws_s3_bucket.this[each.key].id
  rule {
    id     = "tidy"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
    dynamic "expiration" {
      for_each = each.value > 0 ? [each.value] : []
      content { days = expiration.value }
    }
    dynamic "noncurrent_version_expiration" {
      for_each = each.key == "evidence" ? [] : [90]
      content { noncurrent_days = noncurrent_version_expiration.value }
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  for_each = aws_s3_bucket.this
  bucket   = each.value.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{ Sid = "TlsOnly", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [each.value.arn, "${each.value.arn}/*"], Condition = { Bool = { "aws:SecureTransport" = "false" } } }],
      each.key == "access-logs" ? [{ Sid = "LoadBalancer", Effect = "Allow", Principal = { Service = "logdelivery.elasticloadbalancing.amazonaws.com" }, Action = "s3:PutObject", Resource = "${each.value.arn}/*", Condition = { StringEquals = { "aws:SourceAccount" = local.account } } }] : []
    )
  })
  depends_on = [aws_s3_bucket_public_access_block.this]
}
