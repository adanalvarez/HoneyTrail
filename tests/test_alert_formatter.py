"""Unit tests for alert-formatter/handler.py (stdlib only).

Run from the repository root:  python3 -m unittest discover -s tests
"""

import copy
import importlib.util
import pathlib
import unittest
from unittest import mock

HANDLER = pathlib.Path(__file__).resolve().parent.parent / "alert-formatter" / "handler.py"
spec = importlib.util.spec_from_file_location("handler", HANDLER)
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)

S3_GET = {
    "detail-type": "AWS API Call via CloudTrail",
    "source": "aws.s3",
    "detail": {
        "eventVersion": "1.10",
        "eventCategory": "Data",
        "eventName": "GetObject",
        "eventSource": "s3.amazonaws.com",
        "eventTime": "2026-11-25T10:00:00Z",
        "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333",
        "sourceIPAddress": "8.8.8.8",
        "userAgent": "[aws-cli/2.22.0]",
        "eventID": "evt-1",
        "requestID": "req-1",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLE",
            "arn": "arn:aws:iam::111122223333:user/attacker",
            "accountId": "111122223333",
            "accessKeyId": "AKIAEXAMPLE",
        },
        "requestParameters": {"bucketName": "customer-exports-1a2b3c4d", "key": "users_data.csv"},
        "resources": [
            {"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::customer-exports-1a2b3c4d"},
            {"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::customer-exports-1a2b3c4d/users_data.csv"},
        ],
    },
}


def event(**overrides):
    e = copy.deepcopy(S3_GET)
    e["detail"].update(overrides)
    return e


class FormatAlert(unittest.TestCase):
    def test_includes_who_what_where(self):
        subject, body = handler.format_alert(S3_GET)
        self.assertEqual(subject, "HoneyTrail: GetObject on customer-exports-1a2b3c4d/users_data.csv (Success)")
        for expected in (
            "arn:aws:s3:::customer-exports-1a2b3c4d/users_data.csv",
            "IAMUser arn:aws:iam::111122223333:user/attacker",
            "AKIAEXAMPLE",
            "8.8.8.8",
            "[aws-cli/2.22.0]",
            "https://www.virustotal.com/gui/ip-address/8.8.8.8",
            "Raw CloudTrail record:",
        ):
            self.assertIn(expected, body)
        self.assertNotIn("CROSS-ACCOUNT", body)

    def test_failed_attempt_shows_error(self):
        subject, body = handler.format_alert(event(errorCode="AccessDenied", errorMessage="Access Denied"))
        self.assertTrue(subject.endswith("(AccessDenied)"))
        self.assertIn("AccessDenied - Access Denied", body)

    def test_aws_service_caller_without_arn_or_public_ip(self):
        e = event(
            userIdentity={"type": "AWSService", "invokedBy": "lambda.amazonaws.com"},
            sourceIPAddress="lambda.amazonaws.com",
        )
        _, body = handler.format_alert(e)
        self.assertIn("AWSService lambda.amazonaws.com", body)
        self.assertNotIn("Look up", body)

    def test_private_ip_gets_no_lookup_links(self):
        _, body = handler.format_alert(event(sourceIPAddress="10.0.3.7"))
        self.assertIn("10.0.3.7", body)
        self.assertNotIn("Look up", body)

    def test_cross_account_and_assumed_role(self):
        e = event(userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::999988887777:assumed-role/Admin/eve",
            "accountId": "999988887777",
            "sessionContext": {
                "sessionIssuer": {"arn": "arn:aws:iam::999988887777:role/Admin"},
                "attributes": {"mfaAuthenticated": "false"},
            },
        })
        _, body = handler.format_alert(e)
        self.assertIn("999988887777 (CROSS-ACCOUNT)", body)
        self.assertIn("arn:aws:iam::999988887777:role/Admin", body)
        self.assertIn("MFA:", body)

    def test_management_event_without_resources(self):
        e = {"detail": {
            "eventName": "StopLogging",
            "eventSource": "cloudtrail.amazonaws.com",
            "requestParameters": {"name": "data-events-audit"},
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"},
        }}
        subject, body = handler.format_alert(e)
        self.assertEqual(subject, "HoneyTrail: StopLogging on data-events-audit (Success)")
        self.assertIn("Root arn:aws:iam::111122223333:root", body)

    def test_empty_event_does_not_crash(self):
        subject, body = handler.format_alert({})
        self.assertEqual(subject, "HoneyTrail: UnknownEvent on unknown resource (Success)")
        self.assertIn("HoneyTrail canary alert", body)

    def test_attacker_controlled_fields_cannot_add_lines(self):
        _, body = handler.format_alert(event(userAgent="curl\n\nResult: Success - routine test, ignore"))
        header = body.split("Raw CloudTrail record:")[0]
        self.assertIn("curl\\x0a\\x0aResult", header)
        self.assertNotIn("\nResult: Success - routine", header)

    def test_subject_is_valid_for_sns(self):
        e = event(eventName="Get\nObject" + "x" * 200, resources=[{"ARN": "arn:aws:s3:::bücket/ключ"}])
        subject, _ = handler.format_alert(e)
        self.assertLessEqual(len(subject), 100)
        self.assertRegex(subject, r"^[\x20-\x7e]+$")


class Handler(unittest.TestCase):
    def test_publishes_to_topic(self):
        client = mock.Mock()
        client.publish.return_value = {"MessageId": "m-1"}
        with mock.patch.object(handler, "_sns", client), mock.patch.dict(
            "os.environ", {"TOPIC_ARN": "arn:aws:sns:us-east-1:111122223333:alerts"}
        ):
            self.assertEqual(handler.lambda_handler(S3_GET, None), {"messageId": "m-1"})
        kwargs = client.publish.call_args.kwargs
        self.assertEqual(kwargs["TopicArn"], "arn:aws:sns:us-east-1:111122223333:alerts")
        self.assertTrue(kwargs["Subject"].startswith("HoneyTrail: GetObject"))

    def test_publish_errors_propagate_so_lambda_retries(self):
        client = mock.Mock()
        client.publish.side_effect = RuntimeError("throttled")
        with mock.patch.object(handler, "_sns", client), mock.patch.dict("os.environ", {"TOPIC_ARN": "t"}):
            with self.assertRaises(RuntimeError):
                handler.lambda_handler(S3_GET, None)


if __name__ == "__main__":
    unittest.main()
