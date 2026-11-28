# Once a minute, reads every canary event waiting in the SQS buffer, groups the
# events by caller and publishes one readable alert per caller (see alert-formatter/).
# A schedule, not an SQS trigger: SQS triggers use parallel pollers that split
# even a two-call burst into two emails (seen in testing).
# Python standard library only, no dependencies to keep updated.

data "archive_file" "formatter" {
  type        = "zip"
  source_file = "${path.module}/alert-formatter/handler.py"
  output_path = "${path.module}/.build/alert-formatter.zip"
}

resource "aws_iam_role" "formatter" {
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
  name              = "/aws/lambda/${var.name_prefix}-alert-formatter"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role_policy" "formatter" {
  role = aws_iam_role.formatter.id
  name = "publish-alerts"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.formatter.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"]
        Resource = aws_sqs_queue.buffer.arn
      },
    ]
  })
}

resource "aws_lambda_function" "formatter" {
  function_name    = "${var.name_prefix}-alert-formatter"
  description      = "Formats security audit events and publishes them to SNS"
  role             = aws_iam_role.formatter.arn
  runtime          = "python3.14"
  handler          = "handler.lambda_handler"
  architectures    = ["arm64"]
  memory_size      = 128
  timeout          = 60
  filename         = data.archive_file.formatter.output_path
  source_code_hash = data.archive_file.formatter.output_base64sha256

  environment {
    variables = {
      TOPIC_ARN     = aws_sns_topic.alerts.arn
      QUEUE_URL     = aws_sqs_queue.buffer.url
      QUIET_SECONDS = tostring(var.alert_quiet_seconds)
      TRAIL_LOGS    = "s3://${aws_s3_bucket.trail.id}/AWSLogs/${local.account_id}/CloudTrail/${local.region}/"
    }
  }

  logging_config {
    log_format            = "JSON"
    application_log_level = "INFO"
    system_log_level      = "WARN"
  }

  depends_on = [aws_cloudwatch_log_group.formatter, aws_iam_role_policy.formatter]
}

resource "aws_cloudwatch_event_rule" "formatter_schedule" {
  name                = "${var.name_prefix}-alert-formatter-schedule"
  description         = "Sends the alerts collected in the last minute"
  schedule_expression = "rate(1 minute)"
}

resource "aws_cloudwatch_event_target" "formatter_schedule" {
  rule = aws_cloudwatch_event_rule.formatter_schedule.name
  arn  = aws_lambda_function.formatter.arn
}

resource "aws_lambda_permission" "formatter_schedule" {
  function_name = aws_lambda_function.formatter.function_name
  statement_id  = "AllowSchedule"
  action        = "lambda:InvokeFunction"
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.formatter_schedule.arn
}

# v2 deployments made before the formatter became mandatory used count.
moved {
  from = aws_iam_role.formatter[0]
  to   = aws_iam_role.formatter
}
moved {
  from = aws_cloudwatch_log_group.formatter[0]
  to   = aws_cloudwatch_log_group.formatter
}
moved {
  from = aws_iam_role_policy.formatter[0]
  to   = aws_iam_role_policy.formatter
}
moved {
  from = aws_lambda_function.formatter[0]
  to   = aws_lambda_function.formatter
}
