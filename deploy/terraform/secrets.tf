resource "random_id" "jwt_seed" {
  byte_length = 32
}

resource "random_id" "trace_kek" {
  byte_length = 32
}

resource "random_password" "db" {
  length = 32
  # special = false keeps GATEWAY_DATABASE_URL URL-safe without percent-encoding.
  special = false
}

resource "aws_secretsmanager_secret" "jwt_private_key" {
  #checkov:skip=CKV2_AWS_57:Signing seed is generated per stack and injected at task launch; rotation is performed by re-applying/redeploying rather than a rotation Lambda.
  name                    = "${local.name}/jwt-private-key"
  description             = "Ed25519 seed (base64url, 32 bytes) for gateway access-token signing."
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.tags, { Name = "${local.name}-jwt-private-key" })
}

resource "aws_secretsmanager_secret_version" "jwt_private_key" {
  secret_id     = aws_secretsmanager_secret.jwt_private_key.id
  secret_string = random_id.jwt_seed.b64_url
}

resource "aws_secretsmanager_secret" "trace_kek" {
  #checkov:skip=CKV2_AWS_57:Trace KEK is generated per stack and injected at task launch; replacing it takes three steps and keeps the old key for reading (docs/reference.md, Replace the keys), not an automated Lambda.
  name                    = "${local.name}/trace-kek"
  description             = "AES-256 trace envelope KEK (base64url, 32 bytes) for the local KeyWrapper."
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.tags, { Name = "${local.name}-trace-kek" })
}

resource "aws_secretsmanager_secret_version" "trace_kek" {
  secret_id     = aws_secretsmanager_secret.trace_kek.id
  secret_string = random_id.trace_kek.b64_url
}

resource "aws_secretsmanager_secret" "approvers" {
  #checkov:skip=CKV2_AWS_57:Holds operator-managed bcrypt hashes; changed by re-applying with a new value rather than a rotation Lambda.
  name                    = "${local.name}/approvers"
  description             = "JSON list of people who may approve agents, with bcrypt password hashes."
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.tags, { Name = "${local.name}-approvers" })
}

resource "aws_secretsmanager_secret_version" "approvers" {
  secret_id     = aws_secretsmanager_secret.approvers.id
  secret_string = var.approvers
}

resource "aws_secretsmanager_secret" "database_url" {
  #checkov:skip=CKV2_AWS_57:Lab RDS URL secret is generated per stack; production should add a rotation Lambda that updates the RDS master password and secret version.
  name                    = "${local.name}/database-url"
  description             = "PostgreSQL connection URL for the gateway RDS instance."
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_window_in_days

  tags = merge(local.tags, { Name = "${local.name}-database-url" })
}

resource "aws_secretsmanager_secret_version" "database_url" {
  secret_id = aws_secretsmanager_secret.database_url.id
  secret_string = format(
    "postgres://%s:%s@%s/%s?sslmode=require",
    var.db_username,
    random_password.db.result,
    aws_db_instance.postgres.endpoint,
    var.db_name,
  )
}
