output "canaries" {
  description = "Deployed canary resources."
  value = {
    s3_object       = var.enable_s3_canary ? "s3://${aws_s3_bucket.canary[0].id}/${aws_s3_object.canary[0].key}" : null
    dynamodb_table  = var.enable_dynamodb_canary ? aws_dynamodb_table.canary[0].name : null
    lambda_function = var.enable_lambda_canary ? aws_lambda_function.canary[0].function_name : null
  }
}

output "test_commands" {
  description = "Commands that trigger each canary. Expect an email within a few minutes."
  value = merge(
    var.enable_s3_canary ? { s3 = "aws s3 cp s3://${aws_s3_bucket.canary[0].id}/${aws_s3_object.canary[0].key} - --region ${local.region} > /dev/null" } : {},
    var.enable_dynamodb_canary ? { dynamodb = "aws dynamodb scan --table-name ${aws_dynamodb_table.canary[0].name} --max-items 1 --region ${local.region}" } : {},
    var.enable_lambda_canary ? { lambda = "aws lambda invoke --function-name ${aws_lambda_function.canary[0].function_name} --region ${local.region} /dev/stdout" } : {},
  )
}

output "alert_topic_arn" {
  description = "Subscribe more endpoints (chat, webhook, SIEM) here."
  value       = aws_sns_topic.alerts.arn
}

output "dead_letter_queue_url" {
  description = "Alerts that could not be delivered end up here; the delivery-failed alarm fires when it is not empty."
  value       = aws_sqs_queue.dlq.url
}

output "e2e_config" {
  description = "Everything tests/e2e/run_e2e.py needs to find the deployed resources."
  value = {
    region                      = local.region
    account_id                  = local.account_id
    partition                   = local.partition
    alert_quiet_seconds         = var.alert_quiet_seconds
    alert_on_tampering          = var.alert_on_tampering
    alert_on_recon              = var.alert_on_recon
    trail_log_management_events = var.trail_log_management_events
    trail_name                  = aws_cloudtrail.this.name
    trail_arn                   = aws_cloudtrail.this.arn
    trail_bucket                = aws_s3_bucket.trail.id
    topic_arn                   = aws_sns_topic.alerts.arn
    dlq_url                     = aws_sqs_queue.dlq.url
    alarm_name                  = aws_cloudwatch_metric_alarm.delivery_failed.alarm_name
    rule_names                  = { for k, r in aws_cloudwatch_event_rule.this : k => r.name }
    formatter_function          = aws_lambda_function.formatter.function_name
    formatter_schedule_rule     = aws_cloudwatch_event_rule.formatter_schedule.name
    s3 = var.enable_s3_canary ? {
      bucket = aws_s3_bucket.canary[0].id
      key    = aws_s3_object.canary[0].key
    } : null
    dynamodb = var.enable_dynamodb_canary ? {
      table     = aws_dynamodb_table.canary[0].name
      sample_id = length(aws_dynamodb_table_item.canary) > 0 ? jsondecode(aws_dynamodb_table_item.canary[0].item).id.S : null
    } : null
    lambda = var.enable_lambda_canary ? {
      function    = aws_lambda_function.canary[0].function_name
      description = aws_lambda_function.canary[0].description
    } : null
  }
}

output "trail" {
  description = "Trail name and the bucket holding the raw CloudTrail logs."
  value = {
    name   = aws_cloudtrail.this.name
    bucket = aws_s3_bucket.trail.id
  }
}
