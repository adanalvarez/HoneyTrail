# HoneyTrail
<p align="center">
  <img src="HoneyTrail.png" alt="HoneyTrail" width="300" />
</p>

Deploy canary resources in an AWS account and get an alert the moment anyone touches them. Nobody has a legitimate reason to read a canary, so every alert is worth a look.

HoneyTrail deploys three canaries (each can be turned off):

- **S3:** a private bucket with a fake customer file (`users_data.csv`).
- **DynamoDB:** a `CreditCardData` table holding fake, tokenised card records.
- **Lambda:** a `GetAccessKeyForBackups` function that looks like it hands out credentials. It never does. It asks for a change ticket, so a curious attacker calls it again.

## How it works

```mermaid
flowchart LR
  A[Anyone] -->|read, list, invoke| C[Canaries<br/>S3 · DynamoDB · Lambda]
  C -->|data events| T[CloudTrail trail<br/>canary events only]
  T --> L[(S3 log bucket<br/>evidence)]
  T --> E[EventBridge rules]
  E --> B[(SQS buffer)]
  B -->|every minute| F[Formatter Lambda<br/>groups by caller]
  F --> S[SNS topic]
  S -->|short summary| M[Email]
  S -->|raw events as JSON| J[Chat · webhook · SIEM]
  E -. delivery failed .-> Q[(Dead-letter queue)]
  B -. failed 5 times .-> Q
  Q --> W[CloudWatch alarm] --> S
```

- **The trail** records only calls that touch a canary, so you pay only when something happens.
- **EventBridge** receives each call as it happens (no waiting for log files), including failed attempts such as `AccessDenied`, and puts it in an SQS buffer.
- **The formatter** runs once a minute, takes everything waiting in the buffer and sends **one alert per caller and source IP**. If the caller made a call in the last `alert_quiet_seconds` (30 by default), it waits for the next run, up to 4 minutes. That way a whole session arrives as one email: opening and downloading a file in the S3 console makes about ten API calls, and you get one email about one to two minutes later. It uses only the Python standard library, so there are no dependencies to keep updated.
- **Each subscriber gets the right format.** Email gets a short summary (example below). Every other kind of subscriber (SQS, HTTPS, Lambda, `email-json`) gets JSON with the raw CloudTrail records, for SIEMs and automation.
- **Failures are never silent.** If an event cannot be delivered or formatted, it lands in a dead-letter queue and an alarm emails you through the same topic. To read the queued events, run `aws sqs receive-message --queue-url <dead_letter_queue_url output> --attribute-names All --message-attribute-names All`. Purge the queue once you have handled them.

### What an alert email looks like

```
Subject: HoneyTrail: S3 canary accessed by eve (role Admin) from 203.0.113.7

HoneyTrail: S3 canary accessed.

Who:      eve (role Admin)
          arn:aws:sts::111122223333:assumed-role/Admin/eve
          access key ASIAEXAMPLE
From:     203.0.113.7
Client:   AWS console (web browser)
When:     2026-11-28 10:15:01 UTC, 13 calls over 9 seconds
Account:  111122223333 (us-east-1)

What happened
  10:15:01  HeadBucket on customer-exports-1a2b3c4d
  10:15:02  ListObjects on customer-exports-1a2b3c4d/ (2 times)
  10:15:05  PreflightRequest on customer-exports-1a2b3c4d/users_data.csv (4 times)
  10:15:08  HeadObject on customer-exports-1a2b3c4d/users_data.csv (3 times)
  10:15:10  GetObject on customer-exports-1a2b3c4d/users_data.csv

Check the source IP
  VirusTotal: https://www.virustotal.com/gui/ip-address/203.0.113.7
  ...
```

Failed calls, a caller from another AWS account, and changes to the trail or a canary are called out in the email, and tampering comes first in the subject.

## Deploy

Requirements: Terraform 1.7 or newer (tested with 1.13), and AWS credentials allowed to create the resources. Go is **not** needed, because a prebuilt canary binary is included.

> In AWS CloudShell you can install Terraform with:
> ```
> git clone --depth 1 https://github.com/tfutils/tfenv.git ~/.tfenv && mkdir -p ~/bin && ln -s ~/.tfenv/bin/* ~/bin/ && export PATH="$HOME/bin:$PATH" && tfenv install latest && tfenv use latest
> ```

```
git clone https://github.com/adanalvarez/HoneyTrail && cd HoneyTrail
cp terraform.tfvars.example terraform.tfvars   # set alert_email and your names
terraform init
terraform apply
```

1. Confirm the subscription email AWS sends to `alert_email`.
2. Wait about 10 minutes. A new trail needs a few minutes before it logs every call: in testing, two calls made in the first couple of minutes were missed, and none after that.
3. Trigger a canary to check the whole chain: `terraform output test_commands`.

## Configuration

Every setting is optional. These are the ones you will most likely change (the full list is in [variables.tf](variables.tf)):

| Variable | Default | What it does |
|---|---|---|
| `alert_email` | `null` | Email for alerts. Leave null and subscribe chat/webhook/SIEM to the `alert_topic_arn` output instead. |
| `enable_s3_canary` / `enable_dynamodb_canary` / `enable_lambda_canary` | `true` | Choose which canaries to deploy. |
| `s3_bucket_name_prefix`, `dynamodb_table_name`, `lambda_function_name`, `trail_name` | see file | **Change these.** The defaults are public in this repository. |
| `alert_quiet_seconds` | `30` | How long a caller must be quiet before their session is sent as one email (at most 4 minutes after their first call). Lower means faster alerts, but a session may arrive as several emails; `0` sends whatever has arrived at each one-minute run. |
| `alert_on_tampering` | `true` | Alert when the trail is stopped or changed, or a canary is modified or deleted. |
| `alert_on_recon` | `false` | Alert on read-only inspection: Lambda `GetFunction*`/`GetPolicy`, DynamoDB `DescribeTable`, reading this trail's event selectors. Calls from AWS services are ignored. |
| `trail_log_management_events` | `false` | Tampering and recon alerts need *some* trail logging management events (an organization trail usually does). Set this only if none exists. |
| `log_retention_days` | `365` | How long log files are kept. |

## What raises an alert

| Rule | Fires on |
|---|---|
| `canary-access` | Any data event on a canary: S3 object calls (`GetObject`, `HeadObject`, `ListObjects`, `PutObject`, `DeleteObject`…); DynamoDB `GetItem`, `Scan`, `Query`, `BatchGetItem`, PartiQL, writes…; Lambda `Invoke`, including specific versions |
| `*-tamper` | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` on the trail; deleting or re-permissioning a canary |
| `*-recon` | Reading canary metadata (see `alert_on_recon`) |

Your own activity raises alerts too:
- **Every `terraform plan` and `apply`** refreshes state, which reads the canaries. The seeded DynamoDB items and the S3 file raise access alerts. With `alert_on_recon`, reading the table, the function and the trail raises recon alerts as well. Use `terraform plan -refresh=false` for a quiet check of pending changes; it does not detect drift.
- **A `terraform apply` that changes a canary** raises tamper alerts.
- **Scanners that read everything** (Macie, backup tools, some CSPM products) can raise alerts.

Treat those alerts as a sign the pipeline works, or exclude those principals.

## Keeping the canaries believable

- **Unique per deployment:** the CSV content is shuffled (its ETag differs from other installs), the Lambda package includes a generated `config.json` (unique code hash), the DynamoDB items are random, and the canary and log buckets use unrelated random suffixes.
- **Names:** choose names that fit your account. Do not tag resources with anything that says honeypot or HoneyTrail.
- **Known limit:** anyone allowed to call `cloudtrail:GetEventSelectors` can see which resources this trail watches. `alert_on_recon` tells you when that happens.

## Cost

Close to zero while idle. You pay for CloudTrail data events only when they match a canary, DynamoDB on-demand and Lambda only when used, and a few cents of S3 storage for log files. `trail_log_management_events = true` is free only if no other trail in the region already logs management events.

Optional hardening, not on by default because it adds a KMS key and key policies: encrypt the SNS topic and trail with a customer-managed key.

## Updating an earlier v2 deployment

`enrich_alerts` and `alert_batch_window_seconds` were removed: alerts always go through the formatter now, which is what makes grouping possible, and `alert_quiet_seconds` controls the grouping. Delete the old settings from your `terraform.tfvars`, then run `terraform apply -refresh=false`. A normal refresh reads your canaries, and the version you are replacing would email you once for every read. Your existing formatter function, role and log group are kept, not recreated.

## Upgrading from v1

v2 is a new deployment, not an in-place upgrade. Run `terraform destroy` from your v1 checkout first, then deploy v2. Variables have changed:

- `destination_email` → `alert_email`
- `enable_*_event_selector` → `enable_*_canary`
- `enable_sns`, `source_email`, `ses_identities` and `vpnapi_key` were removed. Alerts always go through SNS. The vpnapi.io lookup is replaced by lookup links, so no API key sits in the account.
- v1 left its `requests_layer` Lambda layer behind on destroy; delete it by hand.
- If you relied on v1's DynamoDB canary: its trail selector combined `Equals` and `StartsWith` on the same field. A selector built that way logged nothing at all in testing, so that canary most likely never alerted.

## Development

```
python3 -m unittest discover -s tests    # formatter and e2e runner logic
terraform init && terraform test          # wiring, offline with mocked providers
cd canary-lambda && go test ./... && ./build.sh   # rebuild the canary binary
```

`build.sh` is reproducible (pinned Go toolchain, `-trimpath`, no build ID). Rebuild and compare `sha256sum dist/bootstrap` to verify the committed binary.

To check that the traps work in a real account, follow [tests/e2e/README.md](tests/e2e/README.md): deploy a test stack, then `run_e2e.py` triggers every trap and verifies each alert. Last verified in AWS on 2026-11-28: every trap alerted in the full test, and with the current once-a-minute formatter a 5-call S3 burst arrived as one email about 75 seconds later.
