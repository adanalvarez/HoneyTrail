# --- Where and who to alert -------------------------------------------------

variable "region" {
  description = "AWS region for the canaries, the trail and the alerting."
  type        = string
  default     = "us-east-1"
}

variable "alert_email" {
  description = "Email subscribed to the alert topic. Set null to subscribe something else (chat, webhook, SIEM) to the topic yourself."
  type        = string
  default     = null

  validation {
    condition     = var.alert_email == null || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address or null."
  }
}

variable "alert_quiet_seconds" {
  description = "Alerts are sent once a minute, one per caller and source IP. A caller whose last call is more recent than this is held for the next run (at most 4 minutes), so one session arrives as ONE email. 0 = send at the next run regardless."
  type        = number
  default     = 30

  validation {
    condition     = var.alert_quiet_seconds >= 0 && var.alert_quiet_seconds <= 120
    error_message = "alert_quiet_seconds must be between 0 and 120."
  }
}

variable "alert_on_tampering" {
  description = "Alert when someone stops/changes the trail or modifies/deletes a canary. Needs a trail in this account that logs management events (an organization trail usually does, or set trail_log_management_events)."
  type        = bool
  default     = true
}

variable "alert_on_recon" {
  description = "Alert on read-only reconnaissance of the canaries (Lambda GetFunction*, DynamoDB DescribeTable, reading this trail's event selectors). Needs a trail that logs read management events. Your own terraform plan/apply (state refresh) and some security scanners trigger it."
  type        = bool
  default     = false
}

# --- Canaries -----------------------------------------------------------------

variable "enable_s3_canary" {
  description = "Deploy a private S3 bucket holding a fake customer file."
  type        = bool
  default     = true
}

variable "enable_dynamodb_canary" {
  description = "Deploy a DynamoDB table seeded with fake card records."
  type        = bool
  default     = true
}

variable "enable_lambda_canary" {
  description = "Deploy a Lambda function that looks like it hands out backup credentials."
  type        = bool
  default     = true
}

variable "s3_bucket_name_prefix" {
  description = "Canary bucket name prefix. A random suffix is added to make it globally unique."
  type        = string
  default     = "customer-exports"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,52}$", var.s3_bucket_name_prefix))
    error_message = "Use 2-53 lowercase letters, digits, dots or hyphens."
  }
}

variable "s3_object_key" {
  description = "Key of the fake file in the canary bucket."
  type        = string
  default     = "users_data.csv"
}

variable "dynamodb_table_name" {
  description = "Canary DynamoDB table name."
  type        = string
  default     = "CreditCardData"
}

variable "dynamodb_seed_items" {
  description = "Number of fake items written to the table (0-25). An empty table is an easy tell. Terraform reads each item on every plan/apply, which raises access alerts."
  type        = number
  default     = 5

  validation {
    condition     = var.dynamodb_seed_items >= 0 && var.dynamodb_seed_items <= 25
    error_message = "dynamodb_seed_items must be between 0 and 25."
  }
}

variable "lambda_function_name" {
  description = "Canary Lambda function name."
  type        = string
  default     = "GetAccessKeyForBackups"
}

# --- Trail and log storage ------------------------------------------------------

variable "trail_name" {
  description = "Name of the CloudTrail trail. Pick something that blends in with your normal naming."
  type        = string
  default     = "data-events-audit"
}

variable "trail_log_management_events" {
  description = "Also log management events in this trail. Free if it is the only trail doing so in this region; otherwise extra copies are billed. Only needed for alert_on_tampering/alert_on_recon when no other trail logs management events."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "Days to keep CloudTrail log files and Lambda logs."
  type        = number
  default     = 365
}

variable "force_destroy_logs" {
  description = "Let terraform destroy delete the trail bucket even if it still holds logs (evidence)."
  type        = bool
  default     = false
}

# --- Naming ---------------------------------------------------------------------

variable "name_prefix" {
  description = "Prefix for the alerting resources (SNS topic, rules, queue, alarm, formatter Lambda)."
  type        = string
  default     = "security-audit"

  validation {
    condition     = can(regex("^[a-zA-Z0-9-]{1,32}$", var.name_prefix))
    error_message = "Use 1-32 letters, digits or hyphens."
  }
}

variable "tags" {
  description = "Tags applied to every resource. Do not use tags that reveal these are canaries."
  type        = map(string)
  default     = {}
}
