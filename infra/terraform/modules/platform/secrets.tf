# Passwords and keys are made during `apply` as ephemeral values and written with write-only arguments, so they never
# appear in the Terraform state or plan. Raise `secret_version` to replace them all (docs/runbooks/key-rotation.md).
locals {
  integration_keys = ["SMTP_USERNAME", "SMTP_PASSWORD", "HIBP_API_KEY", "NVD_API_KEY", "ABUSEIPDB_API_KEY", "LLM_API_KEY", "OPENSEARCH_PASSWORD"]
  database_urls    = { database = "cybershield_app", database-owner = "cybershield_migrator" }
}

resource "aws_secretsmanager_secret" "this" {
  for_each                = toset(["database", "database-owner", "redis-token", "redis-url", "jwt", "integrations"])
  name                    = "${local.name}/${each.key}"
  kms_key_id              = module.storage.kms_arns["data"]
  recovery_window_in_days = 30
}

ephemeral "aws_secretsmanager_random_password" "this" {
  for_each            = toset(["database", "database-owner", "redis-token"])
  password_length     = 48
  exclude_punctuation = true
}

ephemeral "tls_private_key" "jwt" {
  algorithm = "ED25519"
}

resource "aws_secretsmanager_secret_version" "database" {
  for_each                 = local.database_urls
  secret_id                = aws_secretsmanager_secret.this[each.key].id
  secret_string_wo         = "postgresql+asyncpg://${each.value}:${ephemeral.aws_secretsmanager_random_password.this[each.key].random_password}@${module.database.host}:5432/cybershield?ssl=verify-full"
  secret_string_wo_version = var.secret_version
}

resource "aws_secretsmanager_secret_version" "redis_token" {
  secret_id                = aws_secretsmanager_secret.this["redis-token"].id
  secret_string_wo         = ephemeral.aws_secretsmanager_random_password.this["redis-token"].random_password
  secret_string_wo_version = var.secret_version
}

# Read back, so that the server and the connection address always hold the same stored value.
ephemeral "aws_secretsmanager_secret_version" "redis_token" {
  secret_id  = aws_secretsmanager_secret_version.redis_token.secret_id
  version_id = aws_secretsmanager_secret_version.redis_token.version_id
}

resource "aws_secretsmanager_secret_version" "redis_url" {
  secret_id                = aws_secretsmanager_secret.this["redis-url"].id
  secret_string_wo         = "rediss://:${ephemeral.aws_secretsmanager_secret_version.redis_token.secret_string}@${module.redis.host}:6379/0"
  secret_string_wo_version = var.secret_version
}

resource "aws_secretsmanager_secret_version" "jwt" {
  secret_id                = aws_secretsmanager_secret.this["jwt"].id
  secret_string_wo         = jsonencode({ private = ephemeral.tls_private_key.jwt.private_key_pem_pkcs8, public = ephemeral.tls_private_key.jwt.public_key_pem })
  secret_string_wo_version = var.secret_version
}

# Starts empty. Fill in the real values in the AWS console; Terraform does not touch them again.
resource "aws_secretsmanager_secret_version" "integrations" {
  secret_id     = aws_secretsmanager_secret.this["integrations"].id
  secret_string = jsonencode({ for k in local.integration_keys : k => "" })
  lifecycle { ignore_changes = [secret_string] }
}
