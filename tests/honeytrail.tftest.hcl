# Wiring tests. All providers that touch AWS or disk are mocked, so these run
# offline without credentials:  terraform init && terraform test

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::canary-bucket" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/CreditCardData" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:GetAccessKeyForBackups" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:111122223333:rule/security-audit-rule" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:111122223333:security-audit-alerts" }
  }
  mock_resource "aws_sqs_queue" {
    defaults = { arn = "arn:aws:sqs:us-east-1:111122223333:security-audit-alerts-dlq" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/x" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:security-audit-alert-delivery-failed" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/x" }
  }
}

mock_provider "local" {}
mock_provider "archive" {}

variables {
  alert_email = "soc@example.com"
}

run "defaults_deploy_all_canaries_with_formatter" {
  assert {
    condition     = [for s in aws_cloudtrail.this.advanced_event_selector : s.name] == ["dynamodb", "dynamodb-2", "lambda", "lambda-2", "s3"]
    error_message = "Expected one trail selector per canary ARN filter."
  }
  assert {
    # Regression guard: a field selector with both operators logged nothing in a real account.
    condition = alltrue(flatten([
      for s in aws_cloudtrail.this.advanced_event_selector : [
        for f in s.field_selector : !(try(length(f.equals), 0) > 0 && try(length(f.starts_with), 0) > 0)
      ]
    ]))
    error_message = "Never combine equals and starts_with in one field selector."
  }
  assert {
    condition = toset(keys(aws_cloudwatch_event_rule.this)) == toset([
      "canary-access", "trail-tamper", "trail-selector-tamper", "s3-tamper", "dynamodb-tamper", "lambda-tamper",
    ])
    error_message = "Unexpected rule set: ${join(", ", keys(aws_cloudwatch_event_rule.this))}"
  }
  assert {
    condition = jsondecode(aws_cloudwatch_event_rule.this["canary-access"].event_pattern).detail.resources.ARN == [
      "arn:aws:dynamodb:us-east-1:111122223333:table/CreditCardData", { prefix = "arn:aws:dynamodb:us-east-1:111122223333:table/CreditCardData/" },
      "arn:aws:lambda:us-east-1:111122223333:function:GetAccessKeyForBackups", { prefix = "arn:aws:lambda:us-east-1:111122223333:function:GetAccessKeyForBackups:" },
      "arn:aws:s3:::canary-bucket", { prefix = "arn:aws:s3:::canary-bucket/" },
    ]
    error_message = "Data-event rule does not match exactly the canary ARNs."
  }
  assert {
    condition     = alltrue([for t in aws_cloudwatch_event_target.this : t.arn == aws_lambda_function.formatter[0].arn && length(t.input_transformer) == 0])
    error_message = "With enrich_alerts, every rule must target the formatter Lambda without a transformer."
  }
  assert {
    condition     = alltrue([for t in aws_cloudwatch_event_target.this : t.dead_letter_config[0].arn == aws_sqs_queue.dlq.arn])
    error_message = "Every target needs the dead-letter queue."
  }
  assert {
    condition     = length(aws_lambda_permission.formatter) == length(aws_cloudwatch_event_rule.this)
    error_message = "Each rule needs permission to invoke the formatter."
  }
  assert {
    condition     = aws_lambda_function_event_invoke_config.formatter[0].destination_config[0].on_failure[0].destination == aws_sqs_queue.dlq.arn
    error_message = "Formatter failures must go to the dead-letter queue."
  }
  assert {
    condition     = length(aws_sns_topic_subscription.email) == 1
    error_message = "Email subscription missing."
  }
  assert {
    condition     = aws_cloudtrail.this.enable_log_file_validation && !aws_s3_bucket.trail.force_destroy
    error_message = "Trail must validate log files and keep evidence on destroy."
  }
  assert {
    condition     = length(aws_dynamodb_table_item.canary) == 5 && can(regex("^[0-9]{4}$", jsondecode(aws_dynamodb_table_item.canary[0].item).card_last4.S))
    error_message = "DynamoDB canary should hold 5 plausible items."
  }
  assert {
    condition     = startswith(aws_s3_object.canary[0].content, "customer_id,full_name,phone\nC") && length(split("\n", aws_s3_object.canary[0].content)) == 152
    error_message = "S3 canary file should be a CSV with a header and 150 shuffled rows."
  }
  assert {
    condition     = jsondecode(local_file.lambda_config[0].content).backup_vault != "backup-vault"
    error_message = "Lambda package must carry a per-deployment config.json."
  }
  assert {
    condition = (
      output.e2e_config.s3.key == "users_data.csv" && output.e2e_config.dynamodb.table == "CreditCardData"
      && output.e2e_config.lambda.function == "GetAccessKeyForBackups" && length(output.e2e_config.rule_names) == 6
      && output.e2e_config.dynamodb.sample_id == jsondecode(aws_dynamodb_table_item.canary[0].item).id.S
    )
    error_message = "e2e_config output must describe the deployment for tests/e2e/run_e2e.py."
  }
}

run "s3_only_without_formatter" {
  variables {
    enable_dynamodb_canary = false
    enable_lambda_canary   = false
    enrich_alerts          = false
    alert_on_tampering     = false
    alert_email            = null
  }

  assert {
    condition     = length(aws_cloudtrail.this.advanced_event_selector) == 1 && length(aws_dynamodb_table.canary) == 0 && length(aws_lambda_function.canary) == 0
    error_message = "Only the S3 canary should exist."
  }
  assert {
    condition     = keys(aws_cloudwatch_event_rule.this) == ["canary-access"]
    error_message = "Only the data-event rule should exist."
  }
  assert {
    condition     = aws_cloudwatch_event_target.this["canary-access"].arn == aws_sns_topic.alerts.arn && length(aws_lambda_function.formatter) == 0
    error_message = "Without enrich_alerts the rule must publish straight to SNS."
  }
  assert {
    # A JSON object, one key per line: the only format that EventBridge both
    # accepts and delivers readably (tested in a real account).
    condition = (
      jsondecode(aws_cloudwatch_event_target.this["canary-access"].input_transformer[0].input_template)["Source IP"] == "<ip>"
      && strcontains(aws_cloudwatch_event_target.this["canary-access"].input_transformer[0].input_template, "\n  \"User agent\": \"<ua>\",\n")
    )
    error_message = "Input template must be a multi-line JSON object with quoted placeholders."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_event_target.this["canary-access"].input_transformer[0].input_template, "<aws.events.rule-name>")
    error_message = "Input template should name the rule."
  }
  assert {
    condition     = strcontains(aws_sns_topic_policy.alerts.policy, "events.amazonaws.com")
    error_message = "Topic policy must let EventBridge publish."
  }
  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "No email subscription expected when alert_email is null."
  }
}

run "recon_rules_use_management_event_state" {
  variables {
    alert_on_recon = true
  }

  assert {
    condition     = alltrue([for k in ["trail-recon", "dynamodb-recon", "lambda-recon"] : aws_cloudwatch_event_rule.this[k].state == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"])
    error_message = "Recon rules must receive read-only management events."
  }
  assert {
    condition     = !contains(keys(aws_cloudwatch_event_rule.this), "s3-recon")
    error_message = "S3 has no recon rule (bucket reads are too noisy)."
  }
  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.this["lambda-recon"].event_pattern).detail.sourceIPAddress == [{ "anything-but" = { suffix = ".amazonaws.com" } }]
    error_message = "Recon rules must ignore AWS service callers."
  }
}

run "management_events_add_a_selector" {
  variables {
    trail_log_management_events = true
  }

  assert {
    condition     = length(aws_cloudtrail.this.advanced_event_selector) == 6 && aws_cloudtrail.this.include_global_service_events
    error_message = "Management events need their own selector."
  }
}

run "at_least_one_canary_is_required" {
  command = plan

  variables {
    enable_s3_canary       = false
    enable_dynamodb_canary = false
    enable_lambda_canary   = false
  }

  expect_failures = [aws_cloudtrail.this]
}

run "invalid_email_is_rejected" {
  command = plan

  variables {
    alert_email = "not-an-email"
  }

  expect_failures = [var.alert_email]
}
