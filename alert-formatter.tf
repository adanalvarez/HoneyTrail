# Optional (enrich_alerts = true): turns the raw CloudTrail event into a
# readable email with every field, IP lookup links and the raw event.
# Python standard library only, no dependencies to keep updated.

data "archive_file" "formatter" {
  count       = var.enrich_alerts ? 1 : 0
  type        = "zip"
  source_file = "${path.module}/alert-formatter/handler.py"
  output_path = "${path.module}/.build/alert-formatter.zip"
}

resource "aws_iam_role" "formatter" {
  count       = var.enrich_alerts ? 1 : 0
  name_prefix = "${substr(var.name_prefix, 0, 26)}-formatter-"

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

resource "aws_cloudwatch_log_group" "formatter" {
  count             = var.enrich_alerts ? 1 : 0
  name              = "/aws/lambda/${var.name_prefix}-alert-formatter"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role_policy" "formatter" {
  count = var.enrich_alerts ? 1 : 0
  role  = aws_iam_role.formatter[0].id
  name  = "publish-alerts"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.formatter[0].arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      },
      {
        # Failed invocations go to the dead-letter queue (see event_invoke_config)
        Effect   = "Allow"
        Action   = "sqs:SendMessage"
        Resource = aws_sqs_queue.dlq.arn
      },
    ]
  })
}

resource "aws_lambda_function" "formatter" {
  count            = var.enrich_alerts ? 1 : 0
  function_name    = "${var.name_prefix}-alert-formatter"
  description      = "Formats security audit events and publishes them to SNS"
  role             = aws_iam_role.formatter[0].arn
  runtime          = "python3.14"
  handler          = "handler.lambda_handler"
  architectures    = ["arm64"]
  memory_size      = 128
  timeout          = 15
  filename         = data.archive_file.formatter[0].output_path
  source_code_hash = data.archive_file.formatter[0].output_base64sha256

  environment {
    variables = { TOPIC_ARN = aws_sns_topic.alerts.arn }
  }

  logging_config {
    log_format            = "JSON"
    application_log_level = "INFO"
    system_log_level      = "WARN"
  }

  depends_on = [aws_cloudwatch_log_group.formatter, aws_iam_role_policy.formatter]
}

resource "aws_lambda_function_event_invoke_config" "formatter" {
  count                        = var.enrich_alerts ? 1 : 0
  function_name                = aws_lambda_function.formatter[0].function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 21600

  destination_config {
    on_failure {
      destination = aws_sqs_queue.dlq.arn
    }
  }
}

resource "aws_lambda_permission" "formatter" {
  for_each      = var.enrich_alerts ? local.rules : {}
  function_name = aws_lambda_function.formatter[0].function_name
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.this[each.key].arn
}
