#!/usr/bin/env python3
"""HoneyTrail end-to-end test against a real AWS account.

Triggers every trap of a deployed HoneyTrail stack, listens on the alert SNS
topic through a temporary SQS queue, and checks that each trap produced an
alert and that the negative controls did not. With --deep it also works out
where a missing alert was lost: in the trail, or between CloudTrail and
EventBridge.

Run from the repository root after `terraform apply` (see tests/e2e/README.md):
    python3 tests/e2e/run_e2e.py --dry-run       # show the plan, no AWS calls
    python3 tests/e2e/run_e2e.py --preflight-only
    python3 tests/e2e/run_e2e.py --deep          # asks before touching the account

Only harmless calls are made: reads, one temporary S3 object and DynamoDB
item that are deleted again, and configuration updates that re-apply the
current values. Requires boto3.
"""

from __future__ import annotations

import argparse
import datetime as dt
import functools
import gzip
import json
import pathlib
import re
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError
except ImportError:  # --dry-run and the unit tests work without boto3
    boto3 = None

    class ClientError(Exception):
        response: dict = {}

REPO = pathlib.Path(__file__).resolve().parents[2]
REPORT_DIR = REPO / ".build" / "e2e"
TEMP_PREFIX = "honeytrail-e2e-"
UA_PROBE = 'honeytrail-e2e "quoted" <angle>'
GROUPS = ("pipeline", "access", "tamper", "recon", "negative")


# --- Checks -------------------------------------------------------------------

@dataclass
class Check:
    id: str
    group: str
    description: str
    expect_alert: bool = True
    event_name: str = ""
    resource: str = ""
    needs: str = ""  # "" | "management" (write events) | "management-read"
    action: object = field(default=None, repr=False)
    token: str | None = None  # text that identifies our alert besides the request ID
    request_id: str | None = None
    call_error: str | None = None
    status: str = "PENDING"  # PENDING, ALERTED, then PASS / FAIL / WARN / SKIP / INFO
    matched_by: str | None = None
    alert_subject: str | None = None
    alert_excerpt: str | None = None  # start of the alert text, kept in the JSON report
    notes: list = field(default_factory=list)

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items() if k != "action"}


def plan_checks(cfg, run_id, groups=GROUPS):
    """Build the list of checks for what is deployed. No AWS calls."""
    checks = []
    s3, ddb, lam = cfg.get("s3"), cfg.get("dynamodb"), cfg.get("lambda")
    if not cfg["alert_on_tampering"]:
        groups = tuple(g for g in groups if g != "tamper")

    def add(group, *items):
        if group in groups:
            checks.extend(items)

    add(
        "pipeline",
        Check("pipeline-listener", "pipeline", "A message published to the alert topic reaches the test listener",
              token=f"e2e-run-{run_id}", action=act_listener_probe),
        Check("pipeline-alarm", "pipeline", f"Delivery-failure alarm {cfg['alarm_name']} notifies the topic",
              token=f"HoneyTrail e2e test {run_id}", action=act_alarm),
    )

    if s3:
        b, k, tmp = s3["bucket"], s3["key"], f"e2e-{run_id}.txt"
        add(
            "access",
            Check("s3-get", "access", f"GetObject s3://{b}/{k} (must return the fake CSV)", event_name="GetObject",
                  resource=b, action=call("s3", "get_object", verify=verify_csv, Bucket=b, Key=k)),
            Check("s3-head", "access", "HeadObject on the canary file", event_name="HeadObject", resource=b,
                  action=call("s3", "head_object", Bucket=b, Key=k)),
            Check("s3-list", "access", "ListObjectsV2 on the canary bucket (open question in v2)",
                  event_name="ListObjects", resource=b, action=call("s3", "list_objects_v2", Bucket=b, MaxKeys=5)),
            Check("s3-get-missing", "access", "GetObject on a key that does not exist (failed attempt)",
                  event_name="GetObject", resource=b,
                  action=call("s3", "get_object", verify=close_body, Bucket=b, Key=f"e2e-missing-{run_id}.csv")),
            Check("s3-put", "access", f"PutObject {tmp} (temporary)", event_name="PutObject", resource=b,
                  action=call("s3", "put_object", verify=remember("s3", b, tmp), Bucket=b, Key=tmp,
                              Body=b"honeytrail e2e test\n")),
            Check("s3-delete", "access", f"DeleteObject {tmp}", event_name="DeleteObject", resource=b,
                  action=call("s3", "delete_object", verify=forget("s3"), Bucket=b, Key=tmp)),
            Check("s3-ua-quote", "access", "GetObject with a user agent containing quotes and angle brackets",
                  event_name="GetObject", resource=b,
                  action=call("s3_ua", "get_object", verify=close_body, Bucket=b, Key=k)),
        )
        add(
            "tamper",
            Check("s3-tamper", "tamper", "PutPublicAccessBlock on the canary bucket (same settings)",
                  event_name="PutBucketPublicAccessBlock", resource=b, needs="management",
                  action=call("s3", "put_public_access_block", Bucket=b, PublicAccessBlockConfiguration={
                      "BlockPublicAcls": True, "IgnorePublicAcls": True,
                      "BlockPublicPolicy": True, "RestrictPublicBuckets": True})),
        )

    if ddb:
        t, sid, tmp_id = ddb["table"], ddb.get("sample_id") or "e2e-none", f"e2e-{run_id}"
        key = {"id": {"S": sid}}
        add(
            "access",
            Check("ddb-getitem", "access", f"GetItem on {t}", event_name="GetItem", resource=t,
                  action=call("dynamodb", "get_item", TableName=t, Key=key)),
            Check("ddb-scan", "access", f"Scan on {t} (must return seeded items)", event_name="Scan", resource=t,
                  action=call("dynamodb", "scan", verify=verify_scan, TableName=t, Limit=5)),
            Check("ddb-query", "access", f"Query on {t}", event_name="Query", resource=t,
                  action=call("dynamodb", "query", TableName=t, KeyConditionExpression="id = :v",
                              ExpressionAttributeValues={":v": {"S": sid}})),
            Check("ddb-batchget", "access", f"BatchGetItem on {t}", event_name="BatchGetItem", resource=t,
                  action=call("dynamodb", "batch_get_item", RequestItems={t: {"Keys": [key]}})),
            Check("ddb-partiql", "access", f"PartiQL SELECT on {t}", event_name="ExecuteStatement", resource=t,
                  action=call("dynamodb", "execute_statement", Statement=f'SELECT * FROM "{t}" WHERE id = ?',
                              Parameters=[{"S": sid}])),
            Check("ddb-put", "access", f"PutItem {tmp_id} (temporary)", event_name="PutItem", resource=t,
                  action=call("dynamodb", "put_item", verify=remember("dynamodb", t, tmp_id), TableName=t,
                              Item={"id": {"S": tmp_id}, "note": {"S": "honeytrail e2e test"}})),
            Check("ddb-delete", "access", f"DeleteItem {tmp_id}", event_name="DeleteItem", resource=t,
                  action=call("dynamodb", "delete_item", verify=forget("dynamodb"), TableName=t,
                              Key={"id": {"S": tmp_id}})),
        )
        add(
            "tamper",
            Check("ddb-tamper", "tamper", "UpdateTable with the current billing mode (may be rejected; still logged)",
                  event_name="UpdateTable", resource=t, needs="management",
                  action=call("dynamodb", "update_table", TableName=t, BillingMode="PAY_PER_REQUEST")),
        )
        add(
            "recon" if cfg["alert_on_recon"] else "negative",
            Check("ddb-recon", "recon" if cfg["alert_on_recon"] else "negative",
                  f"DescribeTable on {t}" + ("" if cfg["alert_on_recon"] else " (recon alerts off: no alert expected)"),
                  expect_alert=cfg["alert_on_recon"], event_name="DescribeTable", resource=t,
                  needs="management-read" if cfg["alert_on_recon"] else "",
                  action=call("dynamodb", "describe_table", TableName=t)),
        )

    if lam:
        f = lam["function"]
        add(
            "access",
            Check("lambda-invoke", "access", f"Invoke {f} without parameters (must ask for ticket_id)",
                  event_name="Invoke", resource=f,
                  action=call("lambda_", "invoke", verify=verify_lambda("MissingParameter"), FunctionName=f,
                              Payload=b"{}")),
            Check("lambda-invoke-ticket", "access", f"Invoke {f} with a ticket (must deny it)",
                  event_name="Invoke", resource=f,
                  action=call("lambda_", "invoke", verify=verify_lambda("TicketNotApproved"), FunctionName=f,
                              Payload=json.dumps({"ticket_id": f"CHG-{run_id}"}).encode())),
            Check("lambda-invoke-qualified", "access", f"Invoke {f}:$LATEST (qualified ARN)",
                  event_name="Invoke", resource=f,
                  action=call("lambda_", "invoke", verify=verify_lambda("MissingParameter"), FunctionName=f,
                              Qualifier="$LATEST", Payload=b"{}")),
        )
        add(
            "tamper",
            Check("lambda-tamper", "tamper", "UpdateFunctionConfiguration with the current description",
                  event_name="UpdateFunctionConfiguration", resource=f, needs="management",
                  action=call("lambda_", "update_function_configuration", FunctionName=f,
                              Description=lam["description"])),
        )
        add(
            "recon",
            *([Check("lambda-recon", "recon", f"GetFunction on {f}", event_name="GetFunction", resource=f,
                     needs="management-read", action=call("lambda_", "get_function", FunctionName=f))]
              if cfg["alert_on_recon"] else []),
        )

    add(
        "tamper",
        Check("trail-tamper", "tamper", "UpdateTrail re-enabling log file validation (already on)",
              event_name="UpdateTrail", resource=cfg["trail_name"], needs="management",
              action=call("cloudtrail", "update_trail", Name=cfg["trail_name"], EnableLogFileValidation=True)),
    )

    if cfg["alert_on_recon"]:
        add(
            "recon",
            Check("trail-recon", "recon", "GetEventSelectors on the trail", event_name="GetEventSelectors",
                  resource=cfg["trail_name"], needs="management-read",
                  action=call("cloudtrail", "get_event_selectors", TrailName=cfg["trail_name"])),
        )

    add(
        "negative",
        Check("negative-log-bucket", "negative", "ListObjectsV2 on the log bucket (not a canary: no alert expected)",
              expect_alert=False, event_name="ListObjects", resource=cfg["trail_bucket"],
              action=call("s3", "list_objects_v2", Bucket=cfg["trail_bucket"], MaxKeys=1)),
    )
    # Run all reads before the (no-op) configuration updates.
    return sorted(checks, key=lambda c: GROUPS.index(c.group))


# --- Actions --------------------------------------------------------------------

def call(service, method, verify=None, **params):
    return functools.partial(_call, service=service, method=method, verify=verify, params=params)


def _call(ctx, check, service, method, verify, params):
    resp = run_call(check, getattr(ctx.clients[service], method), **params)
    if verify:
        verify(ctx, check, resp)


def run_call(check, fn, **kwargs):
    """Call an AWS API, recording the request ID even when the call fails."""
    try:
        resp = fn(**kwargs)
    except ClientError as err:
        check.request_id = err.response.get("ResponseMetadata", {}).get("RequestId")
        check.call_error = err.response.get("Error", {}).get("Code", "Error")
        return None
    check.request_id = resp.get("ResponseMetadata", {}).get("RequestId")
    return resp


def close_body(ctx, check, resp):
    if resp:
        resp["Body"].close()


def verify_csv(ctx, check, resp):
    if not resp:
        check.notes.append(f"FAIL: could not read the canary file ({check.call_error})")
        return
    head = resp["Body"].read(64).decode("utf-8", "replace")
    resp["Body"].close()
    if not head.startswith("customer_id,full_name,phone"):
        check.notes.append(f"WARN: unexpected file content {head[:30]!r}")


def verify_scan(ctx, check, resp):
    if resp and resp.get("Count", 0) == 0:
        check.notes.append("WARN: table is empty (seed items missing)")


def verify_lambda(expected_code):
    def verify(ctx, check, resp):
        if not resp:
            check.notes.append(f"FAIL: invoke failed ({check.call_error})")
            return
        payload = resp["Payload"].read().decode("utf-8", "replace")
        if resp.get("FunctionError"):
            check.notes.append(f"FAIL: decoy function crashed: {payload[:200]}")
        elif expected_code not in payload:
            check.notes.append(f"FAIL: decoy answered {payload[:200]!r}, expected {expected_code}")
    return verify


def remember(kind, *where):
    """After a successful write, note the temporary resource for cleanup."""
    def verify(ctx, check, resp):
        if resp is not None:
            ctx.temporary[kind] = where
    return verify


def forget(kind):
    """After a successful delete, drop the temporary resource from the cleanup list."""
    def verify(ctx, check, resp):
        if resp is not None:
            ctx.temporary.pop(kind, None)
    return verify


def act_listener_probe(ctx, check):
    ctx.clients["sns"].publish(
        TopicArn=ctx.cfg["topic_arn"],
        Subject="HoneyTrail end-to-end test starting",
        Message=f"A HoneyTrail end-to-end test ({check.token}) starts now. "
                "Expect test alerts for the next minutes; they are not an attack.",
    )


def act_alarm(ctx, check):
    # Actions fire only on a state change, so go through OK first (the alarm
    # has no OK action, so that step sends nothing).
    cw = ctx.clients["cloudwatch"]
    ctx.alarm_touched = True
    cw.set_alarm_state(AlarmName=ctx.cfg["alarm_name"], StateValue="OK", StateReason="HoneyTrail e2e test reset")
    time.sleep(2)
    cw.set_alarm_state(AlarmName=ctx.cfg["alarm_name"], StateValue="ALARM", StateReason=check.token)


# --- Matching alerts to checks ----------------------------------------------------

def parse_notification(body):
    """SQS body of an SNS delivery -> (subject, message)."""
    try:
        env = json.loads(body)
    except ValueError:
        return None, body
    if isinstance(env, dict) and env.get("Type") == "Notification":
        return env.get("Subject"), env.get("Message", "")
    return None, body


def alert_document(message):
    """The formatter's machine-readable alert (what non-email subscribers get), or None."""
    try:
        doc = json.loads(message)
    except (TypeError, ValueError):
        return None
    return doc if isinstance(doc, dict) and doc.get("source") == "honeytrail" and isinstance(doc.get("events"), list) else None


def match_alerts(subject, message, checks):
    """Attribute an alert to checks. A HoneyTrail alert groups several events
    (one per API call), so each event is matched on its own: by request ID
    first, then (positive checks only) by event name + resource.
    Returns ([(check, how, event)], [unattributed items])."""
    doc = alert_document(message)
    if doc is None:  # test probe, alarm notification, anything else: one message, one check
        c, how = _match_text(f"{subject or ''}\n{message}", checks)
        return ([(c, how, None)], []) if c else ([], [{"subject": subject, "message": str(message)[:500]}])
    matched, unattributed = [], []
    for event in doc["events"]:
        c, how = _match_event(event, checks, {id(m[0]) for m in matched})
        if c:
            matched.append((c, how, event))
        else:
            unattributed.append({"subject": subject, "event": f"{event.get('eventName')} {event.get('requestID')}",
                                 "userAgent": str(event.get("userAgent"))[:80]})
    return matched, unattributed


def _match_text(text, checks):
    for c in checks:
        if c.status == "PENDING" and any(t and t in text for t in (c.request_id, c.token)):
            return c, "request-id" if c.request_id and c.request_id in text else "token"
    return None, None


def _match_event(event, checks, taken):
    free = [c for c in checks if c.status == "PENDING" and id(c) not in taken]
    for c in free:
        if c.request_id and c.request_id == event.get("requestID"):
            return c, "request-id"
    text = json.dumps(event, default=str)
    for c in free:
        if (c.expect_alert and c.group not in ("pipeline", "preflight") and c.event_name
                and str(event.get("eventName", "")).startswith(c.event_name) and c.resource and c.resource in text):
            return c, "event-name"
    return None, None


def alert_format_notes(subject, doc, event, check):
    """Content problems in an alert that did arrive."""
    if check.group in ("pipeline", "preflight") or doc is None:
        return []
    notes = []
    if not (subject or "").startswith("HoneyTrail: "):
        notes.append(f"WARN: unexpected email subject {subject!r}")
    missing = [k for k in ("summary", "actor", "source_ip", "count", "first_seen") if k not in doc]
    if missing:
        notes.append("WARN: alert JSON lacks " + ", ".join(missing))
    if check.id == "s3-ua-quote" and UA_PROBE not in str((event or {}).get("userAgent", "")):
        notes.append("WARN: user agent with quotes is missing or altered in the alert")
    return notes


def finalize(checks, mgmt, timeout):
    """Turn PENDING/ALERTED into a verdict."""
    for c in checks:
        if c.status not in ("PENDING", "ALERTED"):
            continue
        alerted = c.status == "ALERTED"
        if not c.expect_alert:
            c.status = "FAIL" if alerted else "PASS"
            if alerted:
                c.notes.append("FAIL: alerted although this is not a trap")
        elif alerted:
            c.status = "PASS"
        elif c.needs and mgmt.get("read" if c.needs == "management-read" else "write") is False:
            c.status = "SKIP"
            c.notes.append("no trail in this account/region logs these management events, so EventBridge never sees them")
        else:
            c.status = "FAIL"
            c.notes.append(f"no alert within {timeout}s")
            if c.needs and mgmt.get("read" if c.needs == "management-read" else "write") is None:
                c.notes.append("could not confirm a trail logging management events; if there is none, this is expected")
        if any(str(n).startswith("FAIL:") for n in c.notes):
            c.status = "FAIL"
        elif c.status == "PASS" and any(str(n).startswith("WARN:") for n in c.notes):
            c.status = "WARN"
    return checks


def management_coverage(selectors):
    """GetEventSelectors response -> (logs write management events, logs read ones)."""
    write = read = False
    for s in selectors.get("EventSelectors") or []:
        if s.get("IncludeManagementEvents", True):
            rw = s.get("ReadWriteType", "All")
            write |= rw in ("All", "WriteOnly")
            read |= rw in ("All", "ReadOnly")
    for s in selectors.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in s.get("FieldSelectors", [])}
        if "Management" not in (fields.get("eventCategory", {}).get("Equals") or []):
            continue
        ro = fields.get("readOnly", {}).get("Equals")
        write |= not ro or "false" in ro
        read |= not ro or "true" in ro
    return write, read


# --- Running against AWS ----------------------------------------------------------

class Ctx:
    def __init__(self, cfg, session, run_id):
        self.cfg, self.session, self.run_id = cfg, session, run_id
        self.started = dt.datetime.now(dt.timezone.utc)
        self.temporary = {}  # filled by remember()/forget() as the checks run
        self.alarm_touched = False
        self.dlq_baseline = 0  # set by preflight
        self.alerts = []  # HoneyTrail alerts received: subject and number of events
        self.queue_url = self.subscription_arn = None
        retry = Config(retries={"max_attempts": 5, "mode": "standard"})
        ua = retry.merge(Config(user_agent_extra=UA_PROBE))
        self.clients = {name: session.client(svc, config=retry) for name, svc in (
            ("s3", "s3"), ("dynamodb", "dynamodb"), ("lambda_", "lambda"), ("cloudtrail", "cloudtrail"),
            ("sns", "sns"), ("sqs", "sqs"), ("cloudwatch", "cloudwatch"), ("events", "events"))}
        self.clients["s3_ua"] = session.client("s3", config=ua)

    def start_listener(self):
        sqs, sns = self.clients["sqs"], self.clients["sns"]
        self.queue_url = sqs.create_queue(
            QueueName=f"{TEMP_PREFIX}{self.run_id}",
            Attributes={"SqsManagedSseEnabled": "true", "MessageRetentionPeriod": "3600"},
        )["QueueUrl"]
        queue_arn = sqs.get_queue_attributes(QueueUrl=self.queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        sqs.set_queue_attributes(QueueUrl=self.queue_url, Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"}, "Action": "sqs:SendMessage",
                "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": self.cfg["topic_arn"]}},
            }],
        })})
        self.subscription_arn = sns.subscribe(
            TopicArn=self.cfg["topic_arn"], Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        )["SubscriptionArn"]
        time.sleep(10)  # let the subscription and queue policy propagate

    def receive(self):
        sqs = self.clients["sqs"]
        msgs = sqs.receive_message(QueueUrl=self.queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=20).get("Messages", [])
        for m in msgs:
            sqs.delete_message(QueueUrl=self.queue_url, ReceiptHandle=m["ReceiptHandle"])
        return [parse_notification(m["Body"]) for m in msgs]

    def teardown(self):
        errors = []
        steps = [
            ("unsubscribe listener", lambda: self.subscription_arn and self.clients["sns"].unsubscribe(SubscriptionArn=self.subscription_arn)),
            ("delete listener queue", lambda: self.queue_url and self.clients["sqs"].delete_queue(QueueUrl=self.queue_url)),
            ("reset alarm", lambda: self.alarm_touched and self.clients["cloudwatch"].set_alarm_state(
                AlarmName=self.cfg["alarm_name"], StateValue="OK", StateReason="Reset after HoneyTrail e2e test")),
        ]
        if "s3" in self.temporary:
            b, k = self.temporary["s3"]
            steps.append((f"delete s3://{b}/{k}", lambda: self.clients["s3"].delete_object(Bucket=b, Key=k)))
        if "dynamodb" in self.temporary:
            t, i = self.temporary["dynamodb"]
            steps.append((f"delete item {i}", lambda: self.clients["dynamodb"].delete_item(TableName=t, Key={"id": {"S": i}})))
        for name, step in steps:
            try:
                step()
            except Exception as err:  # keep cleaning up
                errors.append(f"{name}: {err}")
        return errors


def preflight(ctx):
    cfg, cl = ctx.cfg, ctx.clients
    out = []

    def check(cid, desc, fn):
        c = Check(cid, "preflight", desc, expect_alert=False)
        try:
            status, note = fn()
        except ClientError as err:
            status, note = "FAIL", err.response.get("Error", {}).get("Message", str(err))
        c.status = status
        if note:
            c.notes.append(note)
        out.append(c)

    def trail_logging():
        st = cl["cloudtrail"].get_trail_status(Name=cfg["trail_arn"])
        return ("PASS", None) if st.get("IsLogging") else ("FAIL", "trail is not logging")

    def rules():
        bad = []
        for key, name in cfg["rule_names"].items():
            state = cl["events"].describe_rule(Name=name)["State"]
            want = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" if key.endswith("-recon") else "ENABLED"
            if state != want:
                bad.append(f"{name}={state}")
        return ("FAIL", "unexpected state: " + ", ".join(bad)) if bad else ("PASS", f"{len(cfg['rule_names'])} rules enabled")

    def subscriptions():
        subs = cl["sns"].list_subscriptions_by_topic(TopicArn=cfg["topic_arn"])["Subscriptions"]
        pending = [s["Endpoint"] for s in subs if s["SubscriptionArn"] == "PendingConfirmation"]
        if pending:
            return "WARN", "not confirmed yet: " + ", ".join(pending)
        return ("PASS", f"{len(subs)} confirmed") if subs else ("WARN", "nobody is subscribed to the alert topic")

    def dlq():
        # Remembered so that health() only counts failures from this run
        # (a redeploy, for example, can leave a few behind).
        ctx.dlq_baseline = dlq_depth(ctx)
        if ctx.dlq_baseline == 0:
            return "PASS", None
        return "WARN", (f"{ctx.dlq_baseline} old failed deliveries already in the queue (not counted against "
                        f"this run; purge with: aws sqs purge-queue --queue-url {cfg['dlq_url']})")

    def formatter():
        fc = cl["lambda_"].get_function_configuration(FunctionName=cfg["formatter_function"])
        rule = cl["events"].describe_rule(Name=cfg["formatter_schedule_rule"])
        quiet = (fc.get("Environment") or {}).get("Variables", {}).get("QUIET_SECONDS")
        ok = (fc.get("State") == "Active" and fc.get("LastUpdateStatus") in (None, "Successful")
              and rule.get("State") == "ENABLED")
        return ("PASS" if ok else "FAIL"), (f"{fc.get('Runtime')} {fc.get('State')}/{fc.get('LastUpdateStatus')}, "
                                            f"schedule {rule.get('ScheduleExpression')} {rule.get('State')}, quiet period {quiet}s")

    check("preflight-trail", f"Trail {cfg['trail_name']} is logging", trail_logging)
    check("preflight-rules", "EventBridge rules exist with the right state", rules)
    check("preflight-subscriptions", "Alert topic subscriptions confirmed", subscriptions)
    check("preflight-dlq", "Dead-letter queue is empty", dlq)
    check("preflight-formatter", "Formatter Lambda is ready", formatter)

    mgmt = detect_management_trails(ctx)
    c = Check("preflight-management-trail", "preflight", "A trail logs management events (needed by tamper/recon alerts)",
              expect_alert=False, status="INFO")
    c.notes.append(mgmt["summary"])
    out.append(c)
    return out, mgmt


def detect_management_trails(ctx):
    """Does any logging trail in this region record management events?
    Our own trail is judged from config: reading its selectors would itself
    trigger the trail-recon alert."""
    cfg = ctx.cfg
    write = read = bool(cfg["trail_log_management_events"])
    found, unknown = (["this trail"] if write else []), []
    try:
        trails = ctx.clients["cloudtrail"].describe_trails(includeShadowTrails=True)["trailList"]
    except ClientError as err:
        return {"write": None, "read": None, "summary": f"cannot list trails: {err}"}
    for t in trails:
        if t["TrailARN"] == cfg["trail_arn"]:
            continue
        ct = ctx.session.client("cloudtrail", region_name=t.get("HomeRegion", cfg["region"]))
        try:
            if not ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging"):
                continue
            w, r = management_coverage(ct.get_event_selectors(TrailName=t["TrailARN"]))
        except ClientError as err:
            unknown.append(f"{t['Name']} ({err.response.get('Error', {}).get('Code')})")
            continue
        write, read = write or w, read or r
        if w or r:
            found.append(f"{t['Name']} ({'read+write' if w and r else 'write' if w else 'read'})")
    summary = ("found: " + ", ".join(found)) if found else "none found"
    if unknown:
        summary += "; could not inspect: " + ", ".join(unknown)
    # A trail we could not inspect (e.g. an organization trail) may still cover us.
    return {"write": write or (None if unknown else False), "read": read or (None if unknown else False),
            "summary": summary}


def wait_for_alerts(ctx, checks, timeout, grace):
    """Poll the listener until every expected alert arrived (and at least
    `grace` seconds passed for the negative controls), or until timeout."""
    unattributed = []
    start = time.time()
    while time.time() - start < timeout:
        for subject, message in ctx.receive():
            doc = alert_document(message)
            if doc is not None:
                ctx.alerts.append({"subject": subject, "events": len(doc["events"])})
            matched, rest = match_alerts(subject, message, checks)
            unattributed += rest
            for c, how, event in matched:
                c.status, c.matched_by, c.alert_subject = "ALERTED", how, subject
                c.alert_excerpt = json.dumps(event, default=str)[:3000] if event else str(message)[:3000]
                c.notes.extend(alert_format_notes(subject, doc, event, c))
            if matched:
                ids = ", ".join(c.id for c, _, _ in matched)
                print(f"  alert after {int(time.time() - start):>3}s: {ids}" + (f"  [{subject}]" if doc else ""))
        pending = [c for c in checks if c.status == "PENDING" and c.expect_alert]
        if not pending and time.time() - start >= grace:
            break
    return unattributed


def diagnose(ctx, checks, wait):
    """For missing alerts, find out whether CloudTrail recorded the call."""
    missing = [c for c in checks if c.status == "FAIL" and c.expect_alert and c.request_id and not c.matched_by]
    data = [c for c in missing if c.group == "access"]
    mgmt = [c for c in missing if c.group in ("tamper", "recon")]
    if not missing:
        return
    print(f"\nDiagnosing {len(missing)} missing alert(s); log files can take up to 15 minutes...")
    found = {}
    deadline = time.time() + wait
    seen = set()
    while time.time() < deadline and len(found) < len(missing):
        for c, rec in list(_search_trail_logs(ctx, data, seen)) + list(_search_event_history(ctx, mgmt)):
            found.setdefault(c.id, rec)
        if len(found) < len(missing):
            time.sleep(max(0, min(60, deadline - time.time())))
    for c in missing:
        rec = found.get(c.id)
        if not rec:
            where = "this trail's log files" if c.group == "access" else "CloudTrail event history"
            waited = f"{wait // 60} min" if wait >= 60 else f"{wait}s"
            c.notes.append(f"diagnosis: not in {where} after {waited} -> "
                           + ("most likely the trail selector does not capture this call (log files can also "
                              "arrive later than that; compare with checks that did alert)" if c.group == "access"
                              else "CloudTrail has not recorded it (yet)"))
            continue
        arns = [r.get("ARN") for r in rec.get("resources") or []]
        c.notes.append(
            "diagnosis: CloudTrail recorded it but no alert came -> the EventBridge rule did not match "
            + ("(or no trail delivers management events to EventBridge here). " if c.group != "access" else ". ")
            + f"Recorded eventName={rec.get('eventName')}, resources={arns}, "
            + f"requestParameters keys={sorted((rec.get('requestParameters') or {}).keys())}")


def _search_trail_logs(ctx, checks, seen):
    if not checks:
        return
    cfg, s3 = ctx.cfg, ctx.clients["s3"]
    wanted = {c.request_id: c for c in checks}
    days = {ctx.started.date(), dt.datetime.now(dt.timezone.utc).date()}
    for day in sorted(days):
        prefix = f"AWSLogs/{cfg['account_id']}/CloudTrail/{cfg['region']}/{day:%Y/%m/%d}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=cfg["trail_bucket"], Prefix=prefix):
            for obj in page.get("Contents", []):
                if obj["Key"] in seen or obj["LastModified"] < ctx.started - dt.timedelta(minutes=2):
                    continue
                seen.add(obj["Key"])
                body = s3.get_object(Bucket=cfg["trail_bucket"], Key=obj["Key"])["Body"].read()
                for rec in json.loads(gzip.decompress(body)).get("Records", []):
                    if rec.get("requestID") in wanted:
                        yield wanted[rec["requestID"]], rec


def _search_event_history(ctx, checks):
    ct = ctx.clients["cloudtrail"]
    for c in checks:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": c.resource}],
            StartTime=ctx.started - dt.timedelta(minutes=2))
        for page in pages:
            for ev in page.get("Events", []):
                rec = json.loads(ev["CloudTrailEvent"])
                if rec.get("requestID") == c.request_id:
                    yield c, rec


def dlq_depth(ctx):
    attrs = ctx.clients["sqs"].get_queue_attributes(
        QueueUrl=ctx.cfg["dlq_url"],
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]) + int(attrs["ApproximateNumberOfMessagesNotVisible"])


def health(ctx):
    cfg, cw = ctx.cfg, ctx.clients["cloudwatch"]
    out = []
    end = dt.datetime.now(dt.timezone.utc)
    start = ctx.started  # failures from before the run (e.g. a mode switch) are not this run's

    def metric_sum(namespace, name, dims):
        pts = cw.get_metric_statistics(Namespace=namespace, MetricName=name, Dimensions=dims, StartTime=start,
                                       EndTime=end, Period=60, Statistics=["Sum"])["Datapoints"]
        return int(sum(p["Sum"] for p in pts))

    n = dlq_depth(ctx)
    new = n - ctx.dlq_baseline
    c = Check("health-dlq", "health", "No alert ended in the dead-letter queue during this run", expect_alert=False,
              status="PASS" if new <= 0 else "FAIL")
    if new > 0:
        c.notes.append(f"{new} new message(s): aws sqs receive-message --queue-url {cfg['dlq_url']} "
                       "--attribute-names All --message-attribute-names All")
    if ctx.dlq_baseline:
        c.notes.append(f"{ctx.dlq_baseline} message(s) were already there before the run")
    out.append(c)

    if cfg.get("formatter_function"):
        errs = metric_sum("AWS/Lambda", "Errors", [{"Name": "FunctionName", "Value": cfg["formatter_function"]}])
        c = Check("health-formatter", "health", "Formatter Lambda reported no errors", expect_alert=False,
                  status="PASS" if errs == 0 else "FAIL")
        if errs:
            c.notes.append(f"{errs} error(s); see log group /aws/lambda/{cfg['formatter_function']}")
        out.append(c)

    failed, triggered = {}, {}
    for key, name in cfg["rule_names"].items():
        dims = [{"Name": "RuleName", "Value": name}]
        failed[key] = metric_sum("AWS/Events", "FailedInvocations", dims)
        triggered[key] = metric_sum("AWS/Events", "TriggeredRules", dims)
    c = Check("health-rules", "health", "No failed EventBridge deliveries", expect_alert=False,
              status="PASS" if not any(failed.values()) else "FAIL")
    c.notes.append("triggered (metrics lag a few minutes): " + ", ".join(f"{k}={v}" for k, v in triggered.items()))
    if any(failed.values()):
        c.notes.append("failed: " + ", ".join(f"{k}={v}" for k, v in failed.items() if v))
    out.append(c)

    events = sum(a["events"] for a in ctx.alerts)
    c = Check("health-grouping", "health", "Calls are grouped into few alerts", expect_alert=False, status="INFO")
    c.notes.append(f"{len(ctx.alerts)} alert(s) for {events} canary call(s), "
                   f"quiet period {cfg.get('alert_quiet_seconds')}s")
    c.notes += [f"{a['events']:>3} call(s): {a['subject']}" for a in ctx.alerts[:10]]
    out.append(c)
    return out


def cleanup_leftovers(ctx):
    """Remove listener queues and temporary canary data left by interrupted runs."""
    cfg, cl = ctx.cfg, ctx.clients
    urls = cl["sqs"].list_queues(QueueNamePrefix=TEMP_PREFIX).get("QueueUrls", [])
    subs = cl["sns"].list_subscriptions_by_topic(TopicArn=cfg["topic_arn"])["Subscriptions"]
    for s in subs:
        if TEMP_PREFIX in s["Endpoint"] and s["SubscriptionArn"].startswith("arn:"):
            cl["sns"].unsubscribe(SubscriptionArn=s["SubscriptionArn"])
            print(f"unsubscribed {s['Endpoint']}")
    for u in urls:
        cl["sqs"].delete_queue(QueueUrl=u)
        print(f"deleted queue {u}")
    print("Removing temporary canary data (this reads the canaries, so it raises alerts)...")
    if cfg.get("s3"):
        b = cfg["s3"]["bucket"]
        for obj in cl["s3"].list_objects_v2(Bucket=b, Prefix="e2e-").get("Contents", []):
            cl["s3"].delete_object(Bucket=b, Key=obj["Key"])
            print(f"deleted s3://{b}/{obj['Key']}")
    if cfg.get("dynamodb"):
        t = cfg["dynamodb"]["table"]
        items = cl["dynamodb"].scan(TableName=t, FilterExpression="begins_with(id, :p)",
                                    ExpressionAttributeValues={":p": {"S": "e2e-"}}).get("Items", [])
        for it in items:
            cl["dynamodb"].delete_item(TableName=t, Key={"id": it["id"]})
            print(f"deleted item {it['id']['S']}")


# --- CLI ----------------------------------------------------------------------------

def load_config(args):
    if args.outputs_file:
        data = json.loads(pathlib.Path(args.outputs_file).read_text())
        return data.get("e2e_config", {}).get("value", data)
    out = subprocess.run(["terraform", f"-chdir={args.tf_dir}", "output", "-json", "e2e_config"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"Could not read the e2e_config output (deployed with terraform apply?):\n{out.stderr}")
    return json.loads(out.stdout)


def print_report(checks, unattributed):
    print()
    for c in checks:
        print(f"{c.status:<5} {c.group:<9} {c.id:<26} {c.description}")
        for n in c.notes:
            print(f"{'':16}- {n}")
    if unattributed:
        print(f"\n{len(unattributed)} alert(s) not caused by a check (your own deploy, other activity, or a matching problem):")
        for u in unattributed[:10]:
            if "event" in u:
                print(f"  - {u['event']} ({u['userAgent'][:50]})")
            else:
                print(f"  - {u['subject'] or u['message'][:100]!r}")
    counts = {s: sum(c.status == s for c in checks) for s in ("PASS", "WARN", "SKIP", "FAIL")}
    print("\n" + "  ".join(f"{k}: {v}" for k, v in counts.items()))
    return counts


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    p.add_argument("--dry-run", action="store_true", help="print the checks without calling AWS")
    p.add_argument("--preflight-only", action="store_true", help="only inspect the deployment, trigger nothing")
    p.add_argument("--cleanup", action="store_true", help="remove leftovers of interrupted runs")
    p.add_argument("--deep", action="store_true", help="diagnose missing alerts using CloudTrail logs")
    p.add_argument("--groups", default=",".join(GROUPS), help=f"comma-separated subset of {', '.join(GROUPS)}")
    p.add_argument("--timeout", type=int, default=600, help="seconds to wait for alerts (default 600)")
    p.add_argument("--grace", type=int, default=180, help="minimum seconds to wait for negative controls")
    p.add_argument("--deep-wait", type=int, default=1200, help="seconds to wait for CloudTrail log files")
    p.add_argument("--profile", help="AWS profile to use")
    p.add_argument("--tf-dir", default=str(REPO), help="Terraform directory to read outputs from")
    p.add_argument("--outputs-file", help="read `terraform output -json` from this file instead")
    args = p.parse_args(argv)

    cfg = load_config(args)
    groups = tuple(g.strip() for g in args.groups.split(",") if g.strip())
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
    checks = plan_checks(cfg, run_id, groups)

    if args.dry_run:
        print(f"Plan for account {cfg['account_id']} / {cfg['region']} (run {run_id}):")
        for c in checks:
            expect = "alert" if c.expect_alert else "no alert"
            needs = f" [needs {c.needs} trail]" if c.needs else ""
            print(f"  {c.group:<9} {c.id:<26} expect {expect:<8} {c.description}{needs}")
        return 0

    if boto3 is None:
        sys.exit("boto3 is required: pip install boto3")
    session = boto3.Session(profile_name=args.profile, region_name=cfg["region"])
    ident = session.client("sts").get_caller_identity()
    if ident["Account"] != cfg["account_id"]:
        sys.exit(f"Credentials are for account {ident['Account']}, but HoneyTrail is deployed in {cfg['account_id']}.")
    print(f"Account {ident['Account']} ({cfg['region']}) as {ident['Arn']}")

    ctx = Ctx(cfg, session, run_id)
    if args.cleanup:
        cleanup_leftovers(ctx)
        return 0

    pre, mgmt = preflight(ctx)
    if args.preflight_only:
        print_report(pre, [])
        return 1 if any(c.status == "FAIL" for c in pre) else 0

    if not args.yes:
        print(f"\nThis triggers {len(checks)} checks against the canaries above; alerts will be emailed to the topic's subscribers.")
        if not sys.stdin.isatty() or input(f"Type the account ID ({cfg['account_id']}) to continue: ").strip() != cfg["account_id"]:
            sys.exit("Aborted.")

    unattributed = []
    try:
        print("\nStarting listener...")
        ctx.start_listener()
        for c in checks:
            try:
                c.action(ctx, c)
            except Exception as err:  # report and continue with the other traps
                c.notes.append(f"FAIL: trigger raised {type(err).__name__}: {err}")
            err = f" -> {c.call_error}" if c.call_error else ""
            print(f"  triggered {c.id}{err}")
            if c.id == "pipeline-listener":  # make sure we can hear alerts before going on
                unattributed += wait_for_alerts(ctx, [c], 120, 0)
                if c.status != "ALERTED":
                    print("Stopped: the test listener received nothing from the alert topic.")
                    return 2
        print(f"\nWaiting up to {args.timeout}s for alerts...")
        unattributed += wait_for_alerts(ctx, checks, args.timeout, args.grace)
        finalize(checks, mgmt, args.timeout)
        if args.deep:
            diagnose(ctx, checks, args.deep_wait)
        post = health(ctx)
    finally:
        problems = ctx.teardown()
        for problem in problems:
            print(f"cleanup problem: {problem} (run with --cleanup)")

    all_checks = pre + checks + post
    counts = print_report(all_checks, unattributed)
    try:
        ctx.clients["sns"].publish(
            TopicArn=cfg["topic_arn"], Subject="HoneyTrail end-to-end test finished",
            Message=f"Run e2e-run-{run_id} finished: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    except ClientError:
        pass

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    report = REPORT_DIR / f"report-{run_id}.json"
    report.write_text(json.dumps({
        "run_id": run_id, "account": cfg["account_id"], "region": cfg["region"], "caller": ident["Arn"],
        "started": ctx.started.isoformat(), "config": cfg, "management_trails": mgmt,
        "checks": [c.to_dict() for c in all_checks], "unattributed_alerts": unattributed,
    }, indent=2, default=str))
    print(f"Report: {report}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
