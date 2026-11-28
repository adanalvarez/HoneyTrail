"""HoneyTrail alert formatter.

EventBridge puts every canary event in an SQS queue. Once a minute a schedule
runs this function, which takes everything waiting in the queue, groups it by
who made the calls (caller + source IP) and publishes ONE alert per group:

- email subscribers get a short summary a person can read in five seconds;
- every other subscriber (SQS, HTTPS, Lambda, email-json) gets JSON with the
  raw CloudTrail records, for SIEMs and automation.

A caller still active (last call less than QUIET_SECONDS ago) is held for the
next run, up to MAX_HOLD_SECONDS, so one session becomes one email even when it
spans the minute boundary. A single scheduled run (rather than an SQS trigger,
whose parallel pollers split small bursts) is what makes that possible.

Standard library only (boto3 ships with the Lambda runtime). Events whose alert
cannot be published stay in the queue and are retried on later runs; after
repeated failures SQS moves them to the dead-letter queue, which raises an alarm.
"""

import calendar
import ipaddress
import json
import logging
import os
import re
import time

logger = logging.getLogger(__name__)

IP_LOOKUPS = (
    ("VirusTotal", "https://www.virustotal.com/gui/ip-address/{ip}"),
    ("GreyNoise", "https://viz.greynoise.io/ip/{ip}"),
    ("AbuseIPDB", "https://www.abuseipdb.com/check/{ip}"),
    ("Shodan", "https://www.shodan.io/host/{ip}"),
)
SERVICES = {
    "s3.amazonaws.com": "S3",
    "dynamodb.amazonaws.com": "DynamoDB",
    "lambda.amazonaws.com": "Lambda",
}
MAX_CALL_LINES = 25  # lines in the "What happened" list
MAX_VALUE = 200  # characters per field
MAX_JSON = 200_000  # SNS messages are limited to 256 KB
MAX_HOLD_SECONDS = 240  # never delay an alert more than this because the caller is still active
VISIBILITY_SECONDS = 120  # events of a failed alert reappear in the queue after this
MAX_MESSAGES = 1000  # per run; anything beyond waits for the next run

_clients = {}


def lambda_handler(event, context):
    if event.get("detail-type") == "AWS API Call via CloudTrail":
        # Sent by an EventBridge rule directly (for example for a moment while
        # upgrading from an older HoneyTrail): alert right away.
        group = group_events([{"messageId": event.get("id"), "body": json.dumps(event)}])[0]
        if not publish(group):
            raise RuntimeError("could not publish the alert")  # Lambda retries, then gives up loudly
        return {"sent": 1}
    if "Records" in event:
        # A batch from an SQS trigger (an older HoneyTrail, for a moment while
        # upgrading). SQS deletes the batch when we return, so handle it here.
        failures = []
        for group in group_events(event["Records"]):
            if not publish(group):
                failures += [{"itemIdentifier": i} for i in group["message_ids"]]
        return {"batchItemFailures": failures}
    return drain(os.environ["QUEUE_URL"], int(os.environ.get("QUIET_SECONDS", "30")), context)


def drain(queue_url, quiet_seconds, context=None, now=None):
    """Alert on everything waiting in the queue, one alert per caller."""
    messages = receive_all(queue_url, context)
    if not messages:
        return {"received": 0}  # the common case: stay silent, no log line
    handles = {m["MessageId"]: m["ReceiptHandle"] for m in messages}
    now = now if now is not None else time.time()
    result = {"received": len(messages), "sent": 0, "held": 0, "failed": 0}
    for group in group_events([{"messageId": m["MessageId"], "body": m.get("Body")} for m in messages]):
        receipts = [handles[i] for i in group["message_ids"]]
        if should_hold(group["events"], now, quiet_seconds):
            _batch(queue_url, "change_message_visibility_batch", receipts, VisibilityTimeout=0)
            result["held"] += 1
        elif publish(group):
            _batch(queue_url, "delete_message_batch", receipts)
            result["sent"] += 1
        else:
            result["failed"] += 1  # left in the queue: retried after VISIBILITY_SECONDS
    logger.info("Run result: %s", result)
    return result


def receive_all(queue_url, context=None):
    messages = []
    while len(messages) < MAX_MESSAGES:
        if context is not None and context.get_remaining_time_in_millis() < 15_000:
            break
        batch = _client("sqs").receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
            VisibilityTimeout=VISIBILITY_SECONDS,
        ).get("Messages", [])
        if not batch:
            break
        messages += batch
    return messages


def should_hold(events, now, quiet_seconds):
    """Hold a caller whose last call was less than quiet_seconds ago, unless
    their first call is already MAX_HOLD_SECONDS old."""
    times = [_epoch(e.get("eventTime")) for e in events]
    times = [t for t in times if t is not None]
    if not quiet_seconds or not times:
        return False
    return now - max(times) < quiet_seconds and now - min(times) < MAX_HOLD_SECONDS


def publish(group):
    try:
        subject, email, data = format_alert(group["events"])
        response = _client("sns").publish(
            TopicArn=os.environ["TOPIC_ARN"],
            Subject=subject,
            MessageStructure="json",
            Message=json.dumps({"default": data, "email": email}),
        )
        logger.info("Published %s for %d event(s)", response.get("MessageId"), len(group["events"]))
        return True
    except Exception:
        logger.exception("Could not publish the alert for %s", group["key"])
        return False


def _batch(queue_url, method, receipts, **extra):
    """delete_message_batch / change_message_visibility_batch, 10 entries per call."""
    for start in range(0, len(receipts), 10):
        entries = [{"Id": str(i), "ReceiptHandle": r, **extra} for i, r in enumerate(receipts[start:start + 10])]
        getattr(_client("sqs"), method)(QueueUrl=queue_url, Entries=entries)


def _epoch(event_time):
    try:
        return calendar.timegm(time.strptime(event_time, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


# --- Grouping ---------------------------------------------------------------------

def group_events(records):
    """SQS records -> [{key, events (sorted by time), message_ids}], one per caller + IP."""
    groups = {}
    for rec in records:
        try:
            detail = json.loads(rec.get("body") or "{}").get("detail") or {}
        except (ValueError, AttributeError):
            detail = {}
        if not detail:
            # Never drop something we cannot read: alert on it as-is.
            detail = {"eventName": "UnreadableEvent", "raw": str(rec.get("body"))[:2000]}
        key = (_actor_id(detail), detail.get("sourceIPAddress") or "")
        group = groups.setdefault(key, {"key": key, "events": [], "message_ids": []})
        group["events"].append(detail)
        group["message_ids"].append(rec.get("messageId"))
    for group in groups.values():
        group["events"].sort(key=lambda d: d.get("eventTime") or "")
    return list(groups.values())


def _actor_id(d):
    ident = d.get("userIdentity") or {}
    return ident.get("arn") or ident.get("principalId") or ident.get("invokedBy") or ident.get("type") or "unknown"


# --- Formatting -------------------------------------------------------------------

def format_alert(events):
    """One caller's events -> (subject, email text, JSON text)."""
    first, last = events[0], events[-1]
    ident = first.get("userIdentity") or {}
    who = describe_actor(ident)
    ip = first.get("sourceIPAddress") or "unknown"
    account = first.get("recipientAccountId") or "?"
    caller_account = ident.get("accountId")
    summary = summarize(events)

    subject = make_subject(summary, list(activity(events)), who, describe_actor(ident, short=True), ip)

    lines = [
        f"HoneyTrail: {summary}.",
        "",
        f"Who:      {_clean(who)}" + ("" if ident.get("arn") else f" ({_clean(ident.get('type') or 'unknown identity')})"),
    ]
    lines += [f"          {_clean(v)}" for v in (ident.get("arn"), ident.get("accessKeyId") and f"access key {ident['accessKeyId']}") if v]
    lines += [
        f"From:     {_clean(ip)}",
        f"Client:   {describe_clients(events)}",
        f"When:     {describe_time(first, last, len(events))}",
        f"Account:  {_clean(account)} ({_clean(first.get('awsRegion') or '?')})",
    ]
    if caller_account and caller_account != account:
        lines.append(f"Warning:  the caller belongs to ANOTHER AWS account ({_clean(caller_account)})")
    denied = sum(1 for e in events if e.get("errorCode"))
    if denied:
        lines.append(f"Note:     {denied} of {len(events)} calls failed (see below); a failed attempt is still an attempt")

    lines += ["", "What happened"] + describe_calls(events)

    if _is_public_ip(ip):
        lines += ["", "Check the source IP"] + [f"  {name}: {url.format(ip=ip)}" for name, url in IP_LOOKUPS]

    logs = os.environ.get("TRAIL_LOGS")
    lines += [
        "",
        "The raw CloudTrail records are sent as JSON to non-email subscribers of the alert topic"
        + (f", and stored in {logs}" if logs else "") + ".",
    ]
    return subject, "\n".join(lines), _json_message(summary, ident, ip, events)


VERBS = ("modified", "accessed", "inspected")  # most serious first


def activity(events):
    """{verb: [things]} in VERBS order, e.g. {'modified': ['trail'], 'accessed': ['S3', 'Lambda']}."""
    found = {}
    for e in events:
        source = e.get("eventSource") or ""
        thing = "trail" if source == "cloudtrail.amazonaws.com" else SERVICES.get(source, source.split(".")[0] or "unknown")
        if e.get("eventCategory") == "Data" or not e.get("eventCategory"):
            verb = "accessed"
        elif e.get("readOnly") is False or str(e.get("readOnly")).lower() == "false":
            verb = "modified"
        else:
            verb = "inspected"
        things = found.setdefault(verb, [])
        if thing not in things:
            things.append(thing)
    return {verb: found[verb] for verb in VERBS if verb in found}


def summarize(events):
    """'S3 canary accessed', 'the trail modified; S3 and Lambda canaries accessed'..."""
    return "; ".join(f"{_things(things)} {verb}" for verb, things in activity(events).items())


def _things(things):
    canaries = [t for t in things if t != "trail"]
    parts = []
    if canaries:
        parts.append(_join(canaries) + (" canaries" if len(canaries) > 1 else " canary"))
    if "trail" in things:
        parts.append("the trail" if canaries else "trail")
    return " and ".join(parts)


def _join(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def make_subject(summary, verbs, who, who_short, ip):
    """SNS allows 100 characters. Shorten the 'what' first, then the 'who';
    the source IP always stays."""
    for text in (
        f"HoneyTrail: {summary} by {who} from {ip}",
        f"HoneyTrail: canaries {_join(verbs)} by {who} from {ip}",
        f"HoneyTrail: canaries {_join(verbs)} by {who_short} from {ip}",
        f"HoneyTrail: {ip} ({who_short}): canaries {', '.join(verbs)}",
    ):
        if len(text) <= 100:
            return _subject(text)
    return _subject(f"HoneyTrail: {ip} ({who_short})")


def describe_actor(ident, short=False):
    """A human name: 'eve (role Admin)', 'eve (SSO AdministratorAccess)', 'user bob'...
    short=True drops the role: 'eve'."""
    kind = ident.get("type") or ""
    arn = ident.get("arn") or ""
    if kind == "AssumedRole" and "assumed-role/" in arn:
        role, _, session = arn.split("assumed-role/", 1)[1].partition("/")
        if session and short:
            return session
        sso = re.fullmatch(r"AWSReservedSSO_(.+)_[0-9a-f]{16}", role)
        role = f"SSO {sso.group(1)}" if sso else f"role {role}"
        return f"{session} ({role})" if session else role
    if kind == "IAMUser":
        return f"user {arn.rsplit('/', 1)[-1] if arn else ident.get('userName', '?')}"
    if kind == "Root":
        return "the root user"
    if kind == "AWSService":
        return ident.get("invokedBy") or "an AWS service"
    return (arn.rsplit("/", 1)[-1] if arn else "") or ident.get("principalId") or kind or "unknown caller"


def describe_clients(events):
    clients = []
    for e in events:
        ua = str(e.get("userAgent") or "unknown")
        name = "AWS console (web browser)" if re.search(r"console|mozilla", ua, re.I) else _clean(ua)[:120]
        if name not in clients:
            clients.append(name)
    if len(clients) > 3:
        return ", ".join(clients[:3]) + f" and {len(clients) - 3} more"
    return ", ".join(clients)


def describe_time(first, last, count):
    start, end = first.get("eventTime") or "", last.get("eventTime") or ""
    when = start.replace("T", " ").replace("Z", " UTC") or "unknown time"
    if count == 1:
        return when
    span = _seconds_between(start, end)
    return f"{when}, {count} calls" + (f" over {span} seconds" if span is not None else "")


def describe_calls(events):
    """One line per call; identical consecutive calls are collapsed."""
    rows = []
    for e in events:
        what = f"{e.get('eventName') or '?'} on {_short(_resource(e))}"
        result = f" - {e['errorCode']}" if e.get("errorCode") else ""
        row = (what + result, (e.get("eventTime") or "")[11:19])
        if rows and rows[-1][0] == row[0]:
            rows[-1][2] += 1
        else:
            rows.append([row[0], row[1], 1])
    lines = [f"  {t or '--:--:--'}  {_clean(w)}" + (f" ({n} times)" if n > 1 else "") for w, t, n in rows[:MAX_CALL_LINES]]
    hidden = sum(n for _, _, n in rows[MAX_CALL_LINES:])
    if hidden:
        lines.append(f"  ... and {hidden} more calls")
    return lines


def _json_message(summary, ident, ip, events):
    """Machine-readable alert for SIEMs and automation (all non-email subscribers)."""
    doc = {
        "source": "honeytrail",
        "summary": summary,
        "actor": ident,
        "source_ip": ip,
        "first_seen": events[0].get("eventTime"),
        "last_seen": events[-1].get("eventTime"),
        "count": len(events),
        "events": events,
    }
    text = json.dumps(doc, default=str)
    while len(text) > MAX_JSON and len(doc["events"]) > 1:
        doc["events"] = doc["events"][: len(doc["events"]) // 2]
        doc["events_truncated"] = len(events) - len(doc["events"])
        text = json.dumps(doc, default=str)
    return text


def _resource(d):
    """What was touched: an ARN, or the request parameters."""
    resources = d.get("resources") or []
    objects = [r.get("ARN") or r.get("ARNPrefix") for r in resources
               if isinstance(r, dict) and r.get("type") == "AWS::S3::Object" and (r.get("ARN") or r.get("ARNPrefix"))]
    arns = [r.get("ARN") or r.get("ARNPrefix") for r in resources
            if isinstance(r, dict) and (r.get("ARN") or r.get("ARNPrefix"))]
    if objects or arns:
        return (objects or arns)[0]
    params = d.get("requestParameters") or {}
    if params.get("bucketName"):
        return f"{params['bucketName']}/{params.get('key', '')}".rstrip("/")
    for key in ("tableName", "functionName", "name", "trailName"):
        if params.get(key):
            return str(params[key])
    return "unknown resource"


def _short(resource):
    """'arn:aws:s3:::bucket/key' -> 'bucket/key', '...:table/X' -> 'X', '...:function:F' -> 'F'."""
    if resource.startswith("arn:"):
        resource = resource.split(":", 5)[-1]
    return re.sub(r"^(table/|trail/|function:)", "", resource)


def _seconds_between(start, end):
    from datetime import datetime

    try:
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        return int((datetime.strptime(end, fmt) - datetime.strptime(start, fmt)).total_seconds())
    except ValueError:
        return None


def _clean(value):
    """Single-line, bounded text. Several fields (user agent, S3 key, session
    name) are chosen by the caller and must not be able to add lines."""
    text = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", str(value))
    return text if len(text) <= MAX_VALUE else text[:MAX_VALUE] + "..."


def _subject(text):
    # SNS subjects: printable ASCII, no line breaks, at most 100 characters.
    return re.sub(r"[^\x20-\x7e]", "?", text)[:100] or "HoneyTrail alert"


def _is_public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _client(name):
    if name not in _clients:
        import boto3  # provided by the Lambda runtime

        _clients[name] = boto3.client(name)
    return _clients[name]
