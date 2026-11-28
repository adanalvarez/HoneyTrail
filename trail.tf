# A trail that records only calls touching the canaries (plus, optionally,
# management events). You pay only for the events that match.

resource "random_id" "trail_bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "trail" {
  bucket        = "${var.trail_name}-logs-${random_id.trail_bucket_suffix.hex}"
  force_destroy = var.force_destroy_logs
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Versioning keeps overwritten or deleted log files for 30 days, so someone
# covering their tracks cannot simply delete the evidence.
resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    id     = "expire-logs"
    status = "Enabled"
    filter {}

    expiration {
      days = var.log_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.trail]
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
            "s3:x-amz-acl"  = "bucket-owner-full-control"
          }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.trail.arn, "${aws_s3_bucket.trail.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.trail]
}

locals {
  # One selector per ARN filter. Never put Equals and StartsWith on the same
  # field selector: CloudTrail then requires both to match, and in testing
  # such a selector logged nothing at all. Separate selectors are OR'd.
  trail_selectors = concat(
    flatten([for key, canary in local.canaries : [
      for i, f in canary.arn_filters : {
        name = i == 0 ? key : "${key}-${i + 1}"
        field_selectors = [
          { field = "eventCategory", equals = ["Data"], starts_with = null },
          { field = "resources.type", equals = [canary.resource_type], starts_with = null },
          { field = "resources.ARN", equals = f.equals, starts_with = f.starts_with },
        ]
      }
    ]]),
    var.trail_log_management_events ? [{
      name            = "management"
      field_selectors = [{ field = "eventCategory", equals = ["Management"], starts_with = null }]
    }] : [],
  )
}

resource "aws_cloudtrail" "this" {
  name                          = var.trail_name
  s3_bucket_name                = aws_s3_bucket.trail.id
  enable_log_file_validation    = true
  include_global_service_events = var.trail_log_management_events
  is_multi_region_trail         = false

  dynamic "advanced_event_selector" {
    for_each = local.trail_selectors
    content {
      name = advanced_event_selector.value.name

      dynamic "field_selector" {
        for_each = advanced_event_selector.value.field_selectors
        content {
          field       = field_selector.value.field
          equals      = field_selector.value.equals
          starts_with = field_selector.value.starts_with
        }
      }
    }
  }

  # Start logging only after the canaries are seeded, so deploying does not
  # alert on our own writes.
  depends_on = [
    aws_s3_bucket_policy.trail,
    aws_s3_object.canary,
    aws_dynamodb_table_item.canary,
  ]

  lifecycle {
    precondition {
      condition     = length(local.canaries) > 0
      error_message = "Enable at least one canary (enable_s3_canary, enable_dynamodb_canary or enable_lambda_canary)."
    }
  }
}
