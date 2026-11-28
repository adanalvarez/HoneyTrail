# Private bucket with a fake customer file. The file content is shuffled per
# deployment, so its ETag (MD5) differs from every other HoneyTrail install.

resource "random_id" "s3_suffix" {
  count       = var.enable_s3_canary ? 1 : 0
  byte_length = 4
}

resource "random_shuffle" "people" {
  count        = var.enable_s3_canary || var.enable_dynamodb_canary ? 1 : 0
  input        = compact(split("\n", replace(file("${path.module}/canary-content/people.txt"), "\r", "")))
  result_count = 150
}

resource "random_integer" "customer_id_base" {
  count = var.enable_s3_canary ? 1 : 0
  min   = 10000
  max   = 89999
}

locals {
  # people.txt lines look like "Joan J. Gales - 619-983-4620"
  people_rows = var.enable_s3_canary ? [
    for i, line in random_shuffle.people[0].result :
    format("C%06d,%s,%s", random_integer.customer_id_base[0].result + i * 7, trimspace(split(" - ", line)[0]), trimspace(split(" - ", line)[1]))
  ] : []
}

resource "aws_s3_bucket" "canary" {
  count  = var.enable_s3_canary ? 1 : 0
  bucket = "${var.s3_bucket_name_prefix}-${random_id.s3_suffix[0].hex}"
}

resource "aws_s3_bucket_public_access_block" "canary" {
  count                   = var.enable_s3_canary ? 1 : 0
  bucket                  = aws_s3_bucket.canary[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "canary" {
  count  = var.enable_s3_canary ? 1 : 0
  bucket = aws_s3_bucket.canary[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_object" "canary" {
  count        = var.enable_s3_canary ? 1 : 0
  bucket       = aws_s3_bucket.canary[0].id
  key          = var.s3_object_key
  content      = join("\n", concat(["customer_id,full_name,phone"], local.people_rows, [""]))
  content_type = "text/csv"
}
