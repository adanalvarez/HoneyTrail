# Table that looks like it stores tokenised card data, seeded with a few fake
# rows so DescribeTable does not report an empty table.

resource "aws_dynamodb_table" "canary" {
  count        = var.enable_dynamodb_canary ? 1 : 0
  name         = var.dynamodb_table_name
  billing_mode = "PAY_PER_REQUEST" # costs nothing while idle, never throttles
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
}

resource "random_id" "card" {
  count       = var.enable_dynamodb_canary ? var.dynamodb_seed_items : 0
  byte_length = 12
}

# Seeding writes are data events. The trail is created after these items
# (see depends_on in trail.tf), so deploying does not raise alerts.
resource "aws_dynamodb_table_item" "canary" {
  count      = var.enable_dynamodb_canary ? var.dynamodb_seed_items : 0
  table_name = aws_dynamodb_table.canary[0].name
  hash_key   = aws_dynamodb_table.canary[0].hash_key

  item = jsonencode({
    id         = { S = "cus_${substr(random_id.card[count.index].hex, 0, 14)}" }
    cardholder = { S = trimspace(split(" - ", random_shuffle.people[0].result[count.index])[0]) }
    card_token = { S = "tok_${substr(random_id.card[count.index].hex, 4, 20)}" }
    card_brand = { S = element(["visa", "mastercard", "amex"], parseint(substr(random_id.card[count.index].hex, 0, 2), 16)) }
    card_last4 = { S = format("%04d", parseint(substr(random_id.card[count.index].hex, 2, 4), 16) % 10000) }
    exp_month  = { N = tostring(parseint(substr(random_id.card[count.index].hex, 6, 2), 16) % 12 + 1) }
    exp_year   = { N = tostring(2027 + parseint(substr(random_id.card[count.index].hex, 8, 2), 16) % 5) }
  })
}
