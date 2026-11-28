# A Go function that looks like an internal credential-vending tool. Its
# package gets a config.json generated per deployment, so the function's
# CodeSha256 differs from every other HoneyTrail install.

resource "random_id" "lambda_vault" {
  count       = var.enable_lambda_canary ? 1 : 0
  byte_length = 3
}

resource "local_file" "lambda_config" {
  count           = var.enable_lambda_canary ? 1 : 0
  filename        = "${path.module}/canary-lambda/dist/config.json"
  file_permission = "0644"
  content = jsonencode({
    backup_vault      = "backup-vault-${random_id.lambda_vault[0].hex}"
    key_rotation_days = 30
  })
}

data "archive_file" "lambda_canary" {
  count            = var.enable_lambda_canary ? 1 : 0
  type             = "zip"
  source_dir       = "${path.module}/canary-lambda/dist"
  output_path      = "${path.module}/.build/canary-lambda.zip"
  output_file_mode = "0755"
  depends_on       = [local_file.lambda_config]
}

resource "aws_iam_role" "lambda_canary" {
  count       = var.enable_lambda_canary ? 1 : 0
  name_prefix = "${substr(var.lambda_function_name, 0, 37)}-"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
}

resource "aws_cloudwatch_log_group" "lambda_canary" {
  count             = var.enable_lambda_canary ? 1 : 0
  name              = "/aws/lambda/${var.lambda_function_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role_policy" "lambda_canary" {
  count = var.enable_lambda_canary ? 1 : 0
  role  = aws_iam_role.lambda_canary[0].id
  name  = "logs"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.lambda_canary[0].arn}:*"
    }]
  })
}

resource "aws_lambda_function" "canary" {
  count            = var.enable_lambda_canary ? 1 : 0
  function_name    = var.lambda_function_name
  description      = "Issues short-lived access keys for backup jobs"
  role             = aws_iam_role.lambda_canary[0].arn
  runtime          = "provided.al2023"
  handler          = "bootstrap"
  architectures    = ["arm64"]
  memory_size      = 128
  timeout          = 5
  filename         = data.archive_file.lambda_canary[0].output_path
  source_code_hash = data.archive_file.lambda_canary[0].output_base64sha256

  depends_on = [aws_cloudwatch_log_group.lambda_canary, aws_iam_role_policy.lambda_canary]

  lifecycle {
    precondition {
      condition     = fileexists("${path.module}/canary-lambda/dist/bootstrap")
      error_message = "canary-lambda/dist/bootstrap is missing. Run canary-lambda/build.sh (needs Go) or restore it from git."
    }
  }
}
