data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region

  trail_arn = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${var.trail_name}"

  # Each canary contributes one entry. Everything else (trail selectors,
  # EventBridge patterns, test commands) is derived from this map, so adding
  # a canary type means adding one entry here plus its resources.
  canaries = merge(
    var.enable_s3_canary ? {
      s3 = {
        source = "aws.s3"
        # Trail filters (see trail.tf): every object-level call in the bucket,
        # including ListObjects (logged with an ARNPrefix of "bucket/").
        resource_type = "AWS::S3::Object"
        arn_filters   = [{ equals = null, starts_with = ["${aws_s3_bucket.canary[0].arn}/"] }]
        # EventBridge matchers for detail.resources[].ARN
        arn_matchers = [aws_s3_bucket.canary[0].arn, { prefix = "${aws_s3_bucket.canary[0].arn}/" }]
        # Management events that name this canary
        param_name   = "bucketName"
        param_values = [aws_s3_bucket.canary[0].id]
        tamper_events = [
          "DeleteBucket", "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl",
          "DeletePublicAccessBlock", "PutBucketPublicAccessBlock",
        ]
        recon_events = []
      }
    } : {},
    var.enable_dynamodb_canary ? {
      dynamodb = {
        source        = "aws.dynamodb"
        resource_type = "AWS::DynamoDB::Table"
        arn_filters = [
          { equals = [aws_dynamodb_table.canary[0].arn], starts_with = null },
          { equals = null, starts_with = ["${aws_dynamodb_table.canary[0].arn}/"] },
        ]
        arn_matchers  = [aws_dynamodb_table.canary[0].arn, { prefix = "${aws_dynamodb_table.canary[0].arn}/" }]
        param_name    = "tableName"
        param_values  = [aws_dynamodb_table.canary[0].name, aws_dynamodb_table.canary[0].arn]
        tamper_events = ["DeleteTable", "UpdateTable", "PutResourcePolicy", "DeleteResourcePolicy"]
        recon_events  = ["DescribeTable"]
      }
    } : {},
    var.enable_lambda_canary ? {
      lambda = {
        source        = "aws.lambda"
        resource_type = "AWS::Lambda::Function"
        # Unqualified ARN, plus versions/aliases (ARN:qualifier).
        arn_filters = [
          { equals = [aws_lambda_function.canary[0].arn], starts_with = null },
          { equals = null, starts_with = ["${aws_lambda_function.canary[0].arn}:"] },
        ]
        arn_matchers = [aws_lambda_function.canary[0].arn, { prefix = "${aws_lambda_function.canary[0].arn}:" }]
        param_name   = "functionName"
        param_values = [aws_lambda_function.canary[0].function_name, { prefix = aws_lambda_function.canary[0].arn }]
        # Lambda event names carry an API version suffix (GetFunction20150331v2),
        # so these are matched as prefixes.
        tamper_events = [
          { prefix = "DeleteFunction" }, { prefix = "UpdateFunctionCode" },
          { prefix = "UpdateFunctionConfiguration" }, { prefix = "AddPermission" },
        ]
        recon_events = [{ prefix = "GetFunction" }, { prefix = "GetPolicy" }]
      }
    } : {},
  )
}
