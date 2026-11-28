# End-to-end test against AWS

`run_e2e.py` triggers every trap of a deployed HoneyTrail stack and checks that an alert arrives for each one. It listens on the alert SNS topic through a temporary SQS queue. It also checks that the negative controls produce **no** alert.

Use a sandbox or test account. The script only makes harmless calls:
- reads;
- one temporary S3 object and one DynamoDB item, deleted again;
- configuration updates that re-apply the current values.

Every subscriber of the topic receives the test alerts. The run starts and ends with a "HoneyTrail end-to-end test" message so nobody mistakes the alerts for an attack.

## Steps

**0. Credentials.** `aws sts get-caller-identity` must show the test account. Admin rights are simplest. The API calls the script needs are listed under [Permissions](#permissions).

**1. Deploy a test stack** from a separate worktree, so it never shares files or state with a real deployment. The worktree contains only committed code; to test uncommitted changes, copy the directory instead (without `.terraform/`, `.build/` or state files).

```
git worktree add ../HoneyTrail-e2e <branch> && cd ../HoneyTrail-e2e
terraform init
terraform apply -var-file=tests/e2e/test.tfvars -var alert_email=you@example.com
```

Confirm the subscription email, then wait about 10 minutes: a new trail can miss calls made in its first minutes.

**2. Preflight.** This makes read-only checks and triggers nothing:

```
python3 tests/e2e/run_e2e.py --preflight-only
```

The `preflight-management-trail` line shows whether a trail logs management events. Tamper and recon alerts need one. If none is found, redeploy with `-var trail_log_management_events=true`. That is free when no other trail in the region logs management events.

**3. Full run.** It takes about 5–10 minutes, because alerts wait until the caller has gone quiet. `--deep` adds up to 20 minutes, but only when an alert is missing:

```
python3 tests/e2e/run_e2e.py --deep
```

**4. Clean up.**

```
python3 tests/e2e/run_e2e.py --cleanup   # only if a run was interrupted
terraform destroy -var-file=tests/e2e/test.tfvars -var alert_email=you@example.com
cd .. && git worktree remove HoneyTrail-e2e
```

Useful options:
- `--dry-run` lists the checks without calling AWS.
- `--groups access,negative` runs a subset.
- `--timeout` and `--grace` set the waiting times.
- `--profile` picks an AWS profile.

Each run writes a JSON report to `.build/e2e/`.

## What is checked

| Group | Checks | Passes when |
|---|---|---|
| pipeline | A message published to the topic reaches the listener; forcing the delivery-failure alarm into ALARM sends a notification | Both messages arrive |
| access | S3 `GetObject` (content must be the fake CSV), `HeadObject`, `ListObjectsV2`, `GetObject` on a missing key, `PutObject`/`DeleteObject`, `GetObject` with a user agent containing `"` and `<>`; DynamoDB `GetItem`, `Scan` (must return seeded items), `Query`, `BatchGetItem`, PartiQL, `PutItem`/`DeleteItem`; Lambda `Invoke` without and with a ticket (the decoy must answer correctly) and on `$LATEST` | Every call shows up in an alert, matched by request ID, with the expected content |
| tamper | Same-value updates: S3 `PutPublicAccessBlock`, DynamoDB `UpdateTable`, Lambda `UpdateFunctionConfiguration`, `UpdateTrail` | Every call shows up in an alert (SKIP if no management trail) |
| recon | `GetFunction`, `DescribeTable`, `GetEventSelectors` (only when `alert_on_recon`) | Every call shows up in an alert (SKIP if no trail logs read events) |
| negative | `ListObjectsV2` on the log bucket; `DescribeTable` when recon is off | **No** alert |
| health | No new dead-letter messages during the run, formatter errors = 0, EventBridge `FailedInvocations` = 0; how many alerts the calls were grouped into (INFO) | All zero |

## Last verified result

2026-11-28, in an AWS Organizations member account whose organization trail logs management events:
- Every check passed: 34 PASS, 0 FAIL.
- With the formatter triggered by SQS, the test's 25 calls arrived as 3 emails.
- After the formatter moved to a once-a-minute schedule with a quiet period, a 5-call S3 burst arrived as one email about 75 seconds later. The full run has not been repeated on this design yet.
- Runs started within about 2 minutes of creating the trail lost one S3 call each; runs on an older stack lost none.

These checks answered the questions left open by the v2 rewrite, and they now guard against regressions:

| Question | Check | Answer |
|---|---|---|
| Does the trail capture S3 `ListObjects`? | `s3-list` | Yes. The record carries an `ARNPrefix` of `bucket/`. |
| Do qualified Lambda ARNs match? | `lambda-invoke-qualified` | Yes |
| Are the tamper event names right? | `*-tamper` | Yes. The organization trail delivered them in about 30 s. |
| Does the Go decoy run on arm64? | `lambda-invoke*` | Yes, with the expected answers |

Bugs and problems this test found, all fixed:
- **DynamoDB and Lambda data events were never logged.** Their selectors combined `Equals` and `StartsWith` on one field.
- **Alerts sent by EventBridge alone arrived as one quoted line with literal `\n`.** EventBridge accepts only JSON templates. That mode was later removed, because it cannot group calls.

## Reading the result

- **PASS / FAIL / SKIP / WARN** per check. The exit code is 1 when anything fails.
- **WARN:** the alert arrived, but something in it is off, for example the subject or an unfilled field. **INFO** lines list fields that were empty in that event.
- **With `--deep`, a missing alert gets a diagnosis:**
  - *"not in this trail's log files"*: most likely the trail selector does not capture that call. Fix `arn_filters` or `resource_type` in `main.tf`. Log files can arrive late, though: in testing some took more than 30 minutes while their alerts came in seconds. Compare with similar checks that did alert.
  - *"CloudTrail recorded it but no alert came"*: the EventBridge rule did not match. The note shows the recorded `eventName`, resources and parameter names. Fix `arn_matchers`, `tamper_events` or `recon_events` in `main.tf`. For management events, it can also mean no trail delivers them to EventBridge here.
- **"Alerts not caused by a check"** are alerts the script could not attribute: your own deploy, other activity in the account, or a matching problem.

## Permissions

The script calls these APIs:
- `sts:GetCallerIdentity`
- S3: `GetObject`, `PutObject`, `DeleteObject`, `ListBucket`, `PutBucketPublicAccessBlock`
- DynamoDB: `GetItem`, `Scan`, `Query`, `BatchGetItem`, `PartiQLSelect`, `PutItem`, `DeleteItem`, `UpdateTable`, `DescribeTable`
- Lambda: `InvokeFunction`, `UpdateFunctionConfiguration`, `GetFunction`, `GetFunctionConfiguration`
- CloudTrail: `DescribeTrails`, `GetTrailStatus`, `GetEventSelectors`, `UpdateTrail`, `LookupEvents`
- EventBridge: `DescribeRule`
- SNS: `Publish`, `Subscribe`, `Unsubscribe`, `ListSubscriptionsByTopic`
- SQS: `CreateQueue`, `DeleteQueue`, `GetQueueAttributes`, `SetQueueAttributes`, `ReceiveMessage`, `DeleteMessage`, `ListQueues`
- CloudWatch: `SetAlarmState`, `GetMetricStatistics`
- **One email per API call**: about 13 emails for one S3 console download. Calls are now grouped per caller.
- **An SQS trigger split even a two-call burst into two emails**, because SQS reads with at least two parallel pollers. The formatter now runs once a minute on a schedule and waits for the caller to go quiet.
- **Long subjects lost the caller and source IP** (SNS allows 100 characters, and SSO role names are long). Subjects now shrink the description first and always keep the IP.
