# Settings for an end-to-end test deployment (see tests/e2e/README.md).
# Pass the email on the command line:  -var alert_email=you@example.com
# Names differ from the defaults so a test stack never collides with a real one.

name_prefix           = "ht-e2e"
trail_name            = "ht-e2e-trail"
s3_bucket_name_prefix = "ht-e2e-exports"
dynamodb_table_name   = "HtE2eCreditCardData"
lambda_function_name  = "HtE2eGetAccessKeyForBackups"

alert_on_tampering = true
alert_on_recon     = true

force_destroy_logs = true # a test stack must be removable in one go
log_retention_days = 7
