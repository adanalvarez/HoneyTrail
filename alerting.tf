# CloudTrail -> EventBridge rules -> SQS buffer -> formatter Lambda (once a
# minute) -> SNS. The buffer lets the formatter group a caller's calls into one
# alert (a single console download is ~10 API calls). Events that cannot be delivered or
# formatted land in the dead-letter queue and raise an alarm on the same topic,
# so a broken pipeline is never silent.

locals {
  cloudtrail_api = "AWS API Call via CloudTrail"
  trail_names    = [var.trail_name, local.trail_arn]
  # Calls made by AWS services (Config, Security Hub, Inspector...) come from
  # "<service>.amazonaws.com"; recon rules ignore them to avoid noise.
  not_aws_service = [{ "anything-but" = { suffix = ".amazonaws.com" } }]

  data_rules = {
    canary-access = {
      description = "Any call that touches a canary resource"
      state       = "ENABLED"
      pattern = jsonencode({
        "detail-type" = [local.cloudtrail_api]
        detail = {
          eventCategory = ["Data"]
          resources     = { ARN = flatten([for c in local.canaries : c.arn_matchers]) }
        }
      })
    }
  }

  tamper_rules = var.alert_on_tampering ? merge(
    {
      trail-tamper = {
        description = "Trail stopped, deleted or reconfigured"
        state       = "ENABLED"
        pattern = jsonencode({
          source        = ["aws.cloudtrail"]
          "detail-type" = [local.cloudtrail_api]
          detail = {
            eventName         = ["StopLogging", "DeleteTrail", "UpdateTrail"]
            requestParameters = { name = local.trail_names }
          }
        })
      }
      trail-selector-tamper = {
        description = "Trail event selectors changed"
        state       = "ENABLED"
        pattern = jsonencode({
          source        = ["aws.cloudtrail"]
          "detail-type" = [local.cloudtrail_api]
          detail = {
            eventName         = ["PutEventSelectors", "PutInsightSelectors"]
            requestParameters = { trailName = local.trail_names }
          }
        })
      }
    },
    {
      for key, c in local.canaries : "${key}-tamper" => {
        description = "Canary ${key} modified or deleted"
        state       = "ENABLED"
        pattern = jsonencode({
          source        = [c.source]
          "detail-type" = [local.cloudtrail_api]
          detail = {
            eventName         = c.tamper_events
            requestParameters = { (c.param_name) = c.param_values }
          }
        })
      }
    },
  ) : {}

  recon_rules = var.alert_on_recon ? merge(
    {
      trail-recon = {
        description = "Someone read this trail's event selectors"
        state       = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
        pattern = jsonencode({
          source        = ["aws.cloudtrail"]
          "detail-type" = [local.cloudtrail_api]
          detail = {
            eventName         = ["GetEventSelectors"]
            requestParameters = { trailName = local.trail_names }
            sourceIPAddress   = local.not_aws_service
          }
        })
      }
    },
    {
      for key, c in local.canaries : "${key}-recon" => {
        description = "Canary ${key} inspected"
        state       = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
        pattern = jsonencode({
          source        = [c.source]
          "detail-type" = [local.cloudtrail_api]
          detail = {
            eventName         = c.recon_events
            requestParameters = { (c.param_name) = c.param_values }
            sourceIPAddress   = local.not_aws_service
          }
        })
      } if length(c.recon_events) > 0
    },
  ) : {}

  rules = merge(local.data_rules, local.tamper_rules, local.recon_rules)
}

# --- SNS topic ------------------------------------------------------------------

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == null ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowDeliveryFailureAlarm"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts.arn
      Condition = {
        ArnEquals    = { "aws:SourceArn" = aws_cloudwatch_metric_alarm.delivery_failed.arn }
        StringEquals = { "aws:SourceAccount" = local.account_id }
      }
    }]
  })
}

# --- EventBridge rules ----------------------------------------------------------

resource "aws_cloudwatch_event_rule" "this" {
  for_each      = local.rules
  name          = "${var.name_prefix}-${each.key}"
  description   = each.value.description
  state         = each.value.state
  event_pattern = each.value.pattern

  # Created after the trail so its own setup calls are less likely to alert.
  depends_on = [aws_cloudtrail.this]
}

resource "aws_cloudwatch_event_target" "this" {
  for_each = local.rules
  rule     = aws_cloudwatch_event_rule.this[each.key].name
  arn      = aws_sqs_queue.buffer.arn

  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }

  depends_on = [aws_sqs_queue_policy.buffer]
}

# --- Buffer: lets the formatter group a caller's calls into one alert -------------

resource "aws_sqs_queue" "buffer" {
  name                       = "${var.name_prefix}-alert-events"
  sqs_managed_sse_enabled    = true
  visibility_timeout_seconds = 120    # the formatter also sets this when it reads
  message_retention_seconds  = 345600 # 4 days

  # Each run that reads an event counts as a receive: holding an active caller
  # uses up to ~5, failed publishing the rest. Then the event moves to the DLQ (alarm).
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 10
  })
}

resource "aws_sqs_queue_policy" "buffer" {
  queue_url = aws_sqs_queue.buffer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowHoneyTrailRules"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.buffer.arn
      Condition = { ArnEquals = { "aws:SourceArn" = [for r in aws_cloudwatch_event_rule.this : r.arn] } }
    }]
  })
}

# --- Delivery failures ------------------------------------------------------------

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name_prefix}-alerts-dlq"
  message_retention_seconds = 1209600 # 14 days, the maximum
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowHoneyTrailRules"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.dlq.arn
      Condition = { ArnEquals = { "aws:SourceArn" = [for r in aws_cloudwatch_event_rule.this : r.arn] } }
    }]
  })
}

resource "aws_cloudwatch_metric_alarm" "delivery_failed" {
  alarm_name          = "${var.name_prefix}-alert-delivery-failed"
  alarm_description   = "A canary alert could not be delivered. The original event is in SQS queue ${aws_sqs_queue.dlq.name}; check it and the formatter logs."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
