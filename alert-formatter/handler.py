"""HoneyTrail alert formatter.

EventBridge sends the CloudTrail record of a canary interaction; this function
turns it into a readable alert and publishes it to the SNS topic in TOPIC_ARN.

Standard library only (boto3 ships with the Lambda runtime). Errors are not
caught on purpose: Lambda retries, then hands the event to the dead-letter
queue, which triggers the delivery-failure alarm.
"""

import ipaddress
import json
import logging
import os
import re

logger = logging.getLogger(__name__)

IP_LOOKUPS = (
    ("VirusTotal", "https://www.virustotal.com/gui/ip-address/{ip}"),
    ("GreyNoise", "https://viz.greynoise.io/ip/{ip}"),
    ("Shodan", "https://www.shodan.io/host/{ip}"),
    ("AbuseIPDB", "https://www.abuseipdb.com/check/{ip}"),
)
MAX_VALUE = 500  # characters per field
MAX_RAW = 200_000  # SNS messages are limited to 256 KB

_sns = None


def lambda_handler(event, context):
    subject, body = format_alert(event)
    response = _sns_client().publish(
        TopicArn=os.environ["TOPIC_ARN"], Subject=subject, Message=body
    )
    event_id = (event.get("detail") or {}).get("eventID")
    logger.info("Published alert %s for event %s", response.get("MessageId"), event_id)
    return {"messageId": response.get("MessageId")}


def format_alert(event):
    """Return (subject, body) for an EventBridge 'AWS API Call via CloudTrail' event."""
    d = event.get("detail") or {}
    identity = d.get("userIdentity") or {}
    session = identity.get("sessionContext") or {}
    issuer = session.get("sessionIssuer") or {}

    event_name = d.get("eventName") or "UnknownEvent"
    result = d.get("errorCode") or "Success"
    resource = _resource(d)
    who = (
        identity.get("arn")
        or identity.get("invokedBy")
        or identity.get("principalId")
        or "unknown"
    )
    ip = d.get("sourceIPAddress") or ""
    account = d.get("recipientAccountId")
    caller_account = identity.get("accountId")

    subject = _subject(f"HoneyTrail: {event_name} on {_short(resource)} ({result})")

    what = [
        ("Event", f"{event_name} ({d.get('eventSource', '?')})"),
        ("Result", result + (f" - {d['errorMessage']}" if d.get("errorMessage") else "")),
        ("Resource", resource),
        ("Time", d.get("eventTime")),
        ("Account", f"{account} ({d.get('awsRegion', '?')})"),
    ]
    whom = [
        ("Identity", f"{identity.get('type', '?')} {who}"),
        ("Role", issuer.get("arn")),
        (
            "Caller account",
            f"{caller_account} (CROSS-ACCOUNT)" if caller_account and caller_account != account else None,
        ),
        ("Access key", identity.get("accessKeyId")),
        ("MFA", (session.get("attributes") or {}).get("mfaAuthenticated")),
        ("Source IP", ip),
        ("User agent", d.get("userAgent")),
        ("VPC endpoint", d.get("vpcEndpointId")),
    ]

    parts = ["HoneyTrail canary alert", "", "What", *_rows(what), "", "Who", *_rows(whom)]

    if _is_public_ip(ip):
        parts += ["", f"Look up {ip}"]
        parts += [f"  {name}: {url.format(ip=ip)}" for name, url in IP_LOOKUPS]

    raw = json.dumps(d, indent=2, sort_keys=True, default=str)
    if len(raw) > MAX_RAW:
        raw = raw[:MAX_RAW] + "\n... (truncated)"
    parts += [
        "",
        f"Event ID: {_clean(d.get('eventID'))}   Request ID: {_clean(d.get('requestID'))}",
        "",
        "Raw CloudTrail record:",
        raw,
    ]
    return subject, "\n".join(parts)


def _resource(d):
    """Best description of what was touched: an ARN, or the request parameters."""
    resources = d.get("resources") or []
    arns = [r.get("ARN") for r in resources if isinstance(r, dict) and r.get("ARN")]
    objects = [
        r.get("ARN") for r in resources
        if isinstance(r, dict) and r.get("type") == "AWS::S3::Object" and r.get("ARN")
    ]
    if objects or arns:
        return (objects or arns)[0]

    params = d.get("requestParameters") or {}
    if params.get("bucketName"):
        return f"s3://{params['bucketName']}/{params.get('key', '')}"
    for key in ("tableName", "functionName", "name", "trailName"):
        if params.get(key):
            return str(params[key])
    return "unknown resource"


def _short(resource):
    """'arn:aws:s3:::bucket/key' -> 'bucket/key'."""
    if resource.startswith("arn:"):
        return resource.split(":", 5)[-1]
    return resource


def _rows(pairs):
    return [f"  {label + ':':<15}{_clean(value)}" for label, value in pairs if value not in (None, "")]


def _clean(value):
    """Single-line, bounded text. Several fields (user agent, S3 key, error
    message) are chosen by the caller, so they must not be able to add
    lines to the alert."""
    text = str(value)
    text = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", text)
    return text if len(text) <= MAX_VALUE else text[:MAX_VALUE] + "..."


def _subject(text):
    # SNS subjects: printable ASCII, no line breaks, at most 100 characters.
    return re.sub(r"[^\x20-\x7e]", "?", text)[:100] or "HoneyTrail alert"


def _is_public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _sns_client():
    global _sns
    if _sns is None:
        import boto3  # provided by the Lambda runtime

        _sns = boto3.client("sns")
    return _sns
