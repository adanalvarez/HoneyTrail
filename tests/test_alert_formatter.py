"""Unit tests for alert-formatter/handler.py (stdlib only).

Run from the repository root:  python3 -m unittest discover -s tests
"""

import copy
import importlib.util
import json
import pathlib
import unittest
from unittest import mock

HANDLER = pathlib.Path(__file__).resolve().parent.parent / "alert-formatter" / "handler.py"
spec = importlib.util.spec_from_file_location("handler", HANDLER)
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)

BUCKET = "customer-exports-1a2b3c4d"
EVE = {
    "type": "AssumedRole",
    "principalId": "AROAEXAMPLE:eve",
    "arn": "arn:aws:sts::111122223333:assumed-role/Admin/eve",
    "accountId": "111122223333",
    "accessKeyId": "ASIAEXAMPLE",
}


def ev(name, second, key="users_data.csv", ip="8.8.8.8", identity=EVE, **extra):
    resources = [{"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{BUCKET}"}]
    if key is not None:
        resources.append({"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::{BUCKET}/{key}"})
    detail = {
        "eventCategory": "Data", "eventName": name, "eventSource": "s3.amazonaws.com",
        "eventTime": f"2026-11-28T10:15:{second:02d}Z", "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333", "sourceIPAddress": ip,
        "userAgent": "[Mozilla/5.0 (Windows NT 10.0) S3Console/0.4]",
        "userIdentity": copy.deepcopy(identity), "resources": resources,
        "requestID": f"REQ-{name}-{second}", "eventID": f"EVT-{name}-{second}",
    }
    detail.update(extra)
    return detail


# The S3 console download from the bug report: about 13 calls in under a minute.
CONSOLE_DOWNLOAD = [
    ev("HeadBucket", 1, key=None), ev("ListObjects", 2, key=""), ev("ListObjects", 3, key=""),
    ev("ListObjectAnnotations", 4), ev("PreflightRequest", 5), ev("PreflightRequest", 5),
    ev("PreflightRequest", 6), ev("PreflightRequest", 6), ev("GetObjectTagging", 7),
    ev("HeadObject", 8), ev("HeadObject", 8), ev("HeadObject", 9), ev("GetObject", 10),
]


def sqs(*details):
    return [{"messageId": f"m{i}", "body": json.dumps({"detail-type": "AWS API Call via CloudTrail", "detail": d})}
            for i, d in enumerate(details)]


class Grouping(unittest.TestCase):
    def test_console_download_is_one_alert(self):
        groups = handler.group_events(sqs(*CONSOLE_DOWNLOAD))
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["events"]), 13)
        self.assertEqual(groups[0]["message_ids"], [f"m{i}" for i in range(13)])

    def test_different_callers_or_ips_are_separate_alerts(self):
        bob = dict(EVE, arn="arn:aws:iam::111122223333:user/bob", type="IAMUser")
        groups = handler.group_events(sqs(ev("GetObject", 1), ev("GetObject", 2, ip="9.9.9.9"), ev("GetObject", 3, identity=bob)))
        self.assertEqual(len(groups), 3)

    def test_events_are_sorted_by_time(self):
        groups = handler.group_events(sqs(ev("GetObject", 9), ev("HeadBucket", 1, key=None)))
        self.assertEqual([e["eventName"] for e in groups[0]["events"]], ["HeadBucket", "GetObject"])

    def test_unreadable_record_still_alerts(self):
        groups = handler.group_events([{"messageId": "x", "body": "not json"}])
        self.assertEqual(groups[0]["events"][0]["eventName"], "UnreadableEvent")
        subject, email, _ = handler.format_alert(groups[0]["events"])
        self.assertIn("UnreadableEvent", email)


class Email(unittest.TestCase):
    def setUp(self):
        self.subject, self.email, self.data = handler.format_alert(sorted(CONSOLE_DOWNLOAD, key=lambda e: e["eventTime"]))

    def test_subject_says_what_who_where(self):
        self.assertEqual(self.subject, "HoneyTrail: S3 canary accessed by eve (role Admin) from 8.8.8.8")

    def test_email_is_short_and_has_no_json(self):
        self.assertLess(len(self.email.splitlines()), 30)
        self.assertNotIn("{", self.email)
        for expected in (
            "Who:      eve (role Admin)\n",
            "arn:aws:sts::111122223333:assumed-role/Admin/eve",
            "access key ASIAEXAMPLE",
            "From:     8.8.8.8",
            "Client:   AWS console (web browser)",
            "When:     2026-11-28 10:15:01 UTC, 13 calls over 9 seconds",
            "Account:  111122223333 (us-east-1)",
            "https://www.virustotal.com/gui/ip-address/8.8.8.8",
        ):
            self.assertIn(expected, self.email)

    def test_repeated_calls_are_collapsed(self):
        self.assertIn(f"10:15:05  PreflightRequest on {BUCKET}/users_data.csv (4 times)", self.email)
        self.assertIn(f"10:15:08  HeadObject on {BUCKET}/users_data.csv (3 times)", self.email)
        self.assertIn(f"10:15:10  GetObject on {BUCKET}/users_data.csv", self.email)
        self.assertNotIn("CROSS", self.email.upper().replace("ACROSS", ""))

    def test_json_message_carries_every_raw_event(self):
        doc = json.loads(self.data)
        self.assertEqual((doc["count"], len(doc["events"]), doc["source_ip"]), (13, 13, "8.8.8.8"))
        self.assertEqual(doc["events"][0]["requestID"], "REQ-HeadBucket-1")


class Content(unittest.TestCase):
    def test_failed_attempts_are_highlighted(self):
        _, email, _ = handler.format_alert([ev("GetObject", 1, errorCode="AccessDenied")])
        self.assertIn("Note:     1 of 1 calls failed", email)
        self.assertIn("GetObject on customer-exports-1a2b3c4d/users_data.csv - AccessDenied", email)

    def test_cross_account_caller_is_flagged(self):
        other = dict(EVE, accountId="999988887777", arn="arn:aws:sts::999988887777:assumed-role/Admin/eve")
        _, email, _ = handler.format_alert([ev("GetObject", 1, identity=other)])
        self.assertIn("ANOTHER AWS account (999988887777)", email)

    def test_summary_orders_tampering_first(self):
        stop = {"eventCategory": "Management", "readOnly": False, "eventName": "StopLogging",
                "eventSource": "cloudtrail.amazonaws.com", "eventTime": "2026-11-28T10:15:02Z",
                "requestParameters": {"name": "data-events-audit"}, "userIdentity": EVE, "sourceIPAddress": "8.8.8.8"}
        describe = {"eventCategory": "Management", "readOnly": True, "eventName": "DescribeTable",
                    "eventSource": "dynamodb.amazonaws.com", "eventTime": "2026-11-28T10:15:03Z",
                    "requestParameters": {"tableName": "CreditCardData"}, "userIdentity": EVE}
        subject, email, _ = handler.format_alert([ev("GetObject", 1), stop, describe])
        self.assertIn("HoneyTrail: trail modified; S3 canary accessed; DynamoDB canary inspected.", email)
        self.assertEqual(subject, "HoneyTrail: canaries modified, accessed and inspected by eve (role Admin) from 8.8.8.8")
        self.assertIn("StopLogging on data-events-audit", email)
        self.assertIn("DescribeTable on CreditCardData", email)

    def test_long_subject_keeps_who_and_where(self):
        events = [
            {"eventCategory": "Management", "readOnly": False, "eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com"},
            {"eventCategory": "Management", "readOnly": False, "eventName": "UpdateTable", "eventSource": "dynamodb.amazonaws.com"},
            {"eventCategory": "Data", "eventName": "GetObject", "eventSource": "s3.amazonaws.com"},
            {"eventCategory": "Data", "eventName": "Invoke", "eventSource": "lambda.amazonaws.com"},
            {"eventCategory": "Management", "readOnly": True, "eventName": "GetFunction20150331v2", "eventSource": "lambda.amazonaws.com"},
        ]
        for e in events:
            e.update(userIdentity=EVE, sourceIPAddress="203.0.113.7")
        subject, email, _ = handler.format_alert(events)
        self.assertEqual(subject, "HoneyTrail: canaries modified, accessed and inspected by eve (role Admin) from 203.0.113.7")
        self.assertIn("HoneyTrail: DynamoDB canary and the trail modified; S3 and Lambda canaries accessed; Lambda canary inspected.", email)

    def test_sso_roles_are_readable_and_subject_keeps_ip(self):
        sso = dict(EVE, arn="arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/jdoe")
        events = [ev("GetObject", 1, identity=sso, ip="203.0.113.7"),
                  dict(ev("StopLogging", 2, identity=sso, ip="203.0.113.7"), eventCategory="Management", readOnly=False,
                       eventSource="cloudtrail.amazonaws.com"),
                  dict(ev("DescribeTable", 3, identity=sso, ip="203.0.113.7"), eventCategory="Management", readOnly=True,
                       eventSource="dynamodb.amazonaws.com")]
        subject, email, _ = handler.format_alert(events)
        self.assertIn("Who:      jdoe (SSO AdministratorAccess)", email)
        self.assertEqual(subject, "HoneyTrail: canaries modified, accessed and inspected by jdoe from 203.0.113.7")

    def test_subject_never_loses_the_ip(self):
        huge = dict(EVE, arn="arn:aws:sts::111122223333:assumed-role/" + "R" * 64 + "/" + "s" * 64)
        subject, _, _ = handler.format_alert([ev("GetObject", 1, identity=huge, ip="2001:db8::1")])
        self.assertTrue(subject.startswith("HoneyTrail: 2001:db8::1 ("), subject)
        self.assertLessEqual(len(subject), 100)

    def test_lambda_and_dynamodb_resources_are_shortened(self):
        inv = {"eventCategory": "Data", "eventName": "Invoke", "eventSource": "lambda.amazonaws.com",
               "resources": [{"ARN": "arn:aws:lambda:us-east-1:111122223333:function:GetAccessKeyForBackups"}]}
        scan = {"eventCategory": "Data", "eventName": "Scan", "eventSource": "dynamodb.amazonaws.com",
                "resources": [{"ARN": "arn:aws:dynamodb:us-east-1:111122223333:table/CreditCardData"}]}
        subject, email, _ = handler.format_alert([inv, scan])
        self.assertIn("Invoke on GetAccessKeyForBackups", email)
        self.assertIn("Scan on CreditCardData", email)
        self.assertIn("Lambda and DynamoDB canaries accessed", subject)

    def test_aws_service_caller_and_private_ip(self):
        svc = {"type": "AWSService", "invokedBy": "macie.amazonaws.com"}
        subject, email, _ = handler.format_alert([ev("GetObject", 1, identity=svc, ip="10.0.0.7")])
        self.assertIn("by macie.amazonaws.com from 10.0.0.7", subject)
        self.assertIn("Who:      macie.amazonaws.com (AWSService)", email)
        self.assertNotIn("Check the source IP", email)

    def test_attacker_controlled_fields_cannot_add_lines(self):
        e = ev("GetObject", 1, userAgent="curl\nWho:      nobody, routine test")
        _, email, _ = handler.format_alert([e])
        self.assertIn("curl\\x0aWho:", email)
        self.assertEqual(sum(1 for line in email.splitlines() if line.startswith("Who:")), 1)

    def test_long_sessions_are_capped(self):
        events = [ev("GetObject", i % 60, key=f"file{i}.csv") for i in range(60)]
        _, email, _ = handler.format_alert(events)
        self.assertIn(f"... and {60 - handler.MAX_CALL_LINES} more calls", email)

    def test_json_message_stays_under_sns_limit(self):
        events = [ev("GetObject", 1, padding="x" * 20_000) for _ in range(30)]
        doc = json.loads(handler.format_alert(events)[2])
        self.assertLessEqual(len(json.dumps(doc)), handler.MAX_JSON)
        self.assertEqual(doc["count"], 30)
        self.assertGreater(doc["events_truncated"], 0)

    def test_subject_is_valid_for_sns(self):
        weird = dict(EVE, arn="arn:aws:sts::111122223333:assumed-role/Admin/" + "é\n" * 80)
        subject, _, _ = handler.format_alert([ev("GetObject", 1, identity=weird)])
        self.assertLessEqual(len(subject), 100)
        self.assertRegex(subject, r"^[\x20-\x7e]+$")

    def test_trail_log_location_is_mentioned(self):
        with mock.patch.dict("os.environ", {"TRAIL_LOGS": "s3://logs-bucket/AWSLogs/111122223333/CloudTrail/us-east-1/"}):
            _, email, _ = handler.format_alert([ev("GetObject", 1)])
        self.assertIn("stored in s3://logs-bucket/AWSLogs/", email)


class FakeSQS:
    """Queue with fixed messages; records deletes and visibility changes."""

    def __init__(self, details):
        self.pending = [{"MessageId": f"m{i}", "ReceiptHandle": f"r{i}",
                         "Body": json.dumps({"detail-type": "AWS API Call via CloudTrail", "detail": d})}
                        for i, d in enumerate(details)]
        self.deleted, self.released = [], []

    def receive_message(self, **kwargs):
        batch, self.pending = self.pending[:10], self.pending[10:]
        return {"Messages": batch}

    def delete_message_batch(self, QueueUrl, Entries):
        self.deleted += [e["ReceiptHandle"] for e in Entries]

    def change_message_visibility_batch(self, QueueUrl, Entries):
        assert all(e["VisibilityTimeout"] == 0 for e in Entries)
        self.released += [e["ReceiptHandle"] for e in Entries]


LAST = handler._epoch("2026-11-28T10:15:10Z")  # last call of CONSOLE_DOWNLOAD


class Drain(unittest.TestCase):
    def run_drain(self, details, now, quiet=30, publish_error=None):
        sns, sqs = mock.Mock(), FakeSQS(details)
        sns.publish.side_effect = publish_error or (lambda **kw: {"MessageId": "sns-1"})
        with mock.patch.dict(handler._clients, {"sns": sns, "sqs": sqs}, clear=True), \
                mock.patch.dict("os.environ", {"TOPIC_ARN": "arn:aws:sns:us-east-1:111122223333:t"}):
            result = handler.drain("queue-url", quiet, now=now)
        return result, sns, sqs

    def test_console_download_becomes_one_alert(self):
        result, sns, sqs = self.run_drain(CONSOLE_DOWNLOAD, now=LAST + 45)
        self.assertEqual(result, {"received": 13, "sent": 1, "held": 0, "failed": 0})
        self.assertEqual(sns.publish.call_count, 1)
        kwargs = sns.publish.call_args.kwargs
        self.assertEqual(kwargs["MessageStructure"], "json")
        message = json.loads(kwargs["Message"])
        self.assertEqual(set(message), {"default", "email"})
        self.assertEqual(json.loads(message["default"])["count"], 13)
        self.assertEqual(sorted(sqs.deleted), sorted(f"r{i}" for i in range(13)))

    def test_active_caller_is_held_for_the_next_run(self):
        result, sns, sqs = self.run_drain(CONSOLE_DOWNLOAD, now=LAST + 10)
        self.assertEqual((result["held"], result["sent"]), (1, 0))
        sns.publish.assert_not_called()
        self.assertEqual(len(sqs.released), 13)
        self.assertEqual(sqs.deleted, [])

    def test_hold_is_capped(self):
        long_session = [ev("GetObject", 0), ev("GetObject", 0)]
        long_session[0]["eventTime"] = "2026-11-28T10:10:00Z"  # first call 5+ minutes before "now"
        result, sns, _ = self.run_drain(long_session, now=LAST + 5)
        self.assertEqual((result["held"], result["sent"]), (0, 1))

    def test_quiet_zero_never_holds(self):
        result, _, _ = self.run_drain(CONSOLE_DOWNLOAD, now=LAST + 1, quiet=0)
        self.assertEqual(result["sent"], 1)

    def test_two_callers_two_alerts(self):
        result, sns, _ = self.run_drain([ev("GetObject", 1), ev("GetObject", 2, ip="9.9.9.9")], now=LAST + 60)
        self.assertEqual((result["sent"], sns.publish.call_count), (2, 2))

    def test_failed_alert_stays_in_the_queue(self):
        with self.assertLogs(handler.logger, "ERROR"):
            result, _, sqs = self.run_drain([ev("GetObject", 1)], now=LAST + 60, publish_error=RuntimeError("throttled"))
        self.assertEqual(result["failed"], 1)
        self.assertEqual((sqs.deleted, sqs.released), ([], []))

    def test_empty_queue_is_silent(self):
        with self.assertNoLogs(handler.logger, "INFO"):
            result, sns, _ = self.run_drain([], now=LAST)
        self.assertEqual(result, {"received": 0})
        sns.publish.assert_not_called()

    def test_should_hold_ignores_unreadable_times(self):
        self.assertFalse(handler.should_hold([{"eventTime": "garbage"}], LAST, 30))


class Handler(unittest.TestCase):
    def test_scheduled_run_drains_the_queue(self):
        with mock.patch.object(handler, "drain", return_value={"received": 0}) as drain, \
                mock.patch.dict("os.environ", {"QUEUE_URL": "q", "QUIET_SECONDS": "20"}):
            handler.lambda_handler({"source": "aws.events", "detail-type": "Scheduled Event"}, None)
        drain.assert_called_once_with("q", 20, None)

    def test_sqs_trigger_batch_is_not_dropped_during_upgrade(self):
        sns = mock.Mock()
        sns.publish.side_effect = [{"MessageId": "ok"}, RuntimeError("throttled")]
        with mock.patch.dict(handler._clients, {"sns": sns}, clear=True), mock.patch.dict("os.environ", {"TOPIC_ARN": "t"}), \
                self.assertLogs(handler.logger, "ERROR"):
            result = handler.lambda_handler({"Records": sqs(ev("GetObject", 1), ev("GetObject", 2, ip="9.9.9.9"))}, None)
        self.assertEqual(result, {"batchItemFailures": [{"itemIdentifier": "m1"}]})
        self.assertEqual(sns.publish.call_count, 2)

    def test_direct_eventbridge_invocation_is_not_dropped(self):
        sns = mock.Mock()
        sns.publish.return_value = {"MessageId": "ok"}
        event = {"id": "evt-1", "detail-type": "AWS API Call via CloudTrail", "detail": ev("GetObject", 1)}
        with mock.patch.dict(handler._clients, {"sns": sns}, clear=True), mock.patch.dict("os.environ", {"TOPIC_ARN": "t"}):
            self.assertEqual(handler.lambda_handler(event, None), {"sent": 1})
            sns.publish.side_effect = RuntimeError("throttled")
            with self.assertLogs(handler.logger, "ERROR"), self.assertRaises(RuntimeError):
                handler.lambda_handler(event, None)


if __name__ == "__main__":
    unittest.main()
