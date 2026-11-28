"""Unit tests for the offline logic of tests/e2e/run_e2e.py (no AWS, no boto3 needed).

Run from the repository root:  python3 -m unittest discover -s tests
"""

import importlib.util
import json
import pathlib
import sys
import unittest

RUNNER = pathlib.Path(__file__).resolve().parent / "e2e" / "run_e2e.py"
spec = importlib.util.spec_from_file_location("run_e2e", RUNNER)
e2e = importlib.util.module_from_spec(spec)
sys.modules["run_e2e"] = e2e  # dataclasses look the module up while it loads
spec.loader.exec_module(e2e)

CFG = {
    "region": "us-east-1", "account_id": "111122223333", "partition": "aws",
    "alert_quiet_seconds": 30, "alert_on_tampering": True, "alert_on_recon": False,
    "trail_log_management_events": False,
    "trail_name": "data-events-audit", "trail_arn": "arn:aws:cloudtrail:us-east-1:111122223333:trail/data-events-audit",
    "trail_bucket": "data-events-audit-logs-0a1b2c3d",
    "topic_arn": "arn:aws:sns:us-east-1:111122223333:security-audit-alerts",
    "dlq_url": "https://sqs.us-east-1.amazonaws.com/111122223333/security-audit-alerts-dlq",
    "alarm_name": "security-audit-alert-delivery-failed",
    "rule_names": {"canary-access": "security-audit-canary-access"},
    "formatter_function": "security-audit-alert-formatter",
    "s3": {"bucket": "customer-exports-1a2b3c4d", "key": "users_data.csv"},
    "dynamodb": {"table": "CreditCardData", "sample_id": "cus_abc"},
    "lambda": {"function": "GetAccessKeyForBackups", "description": "Issues short-lived access keys for backup jobs"},
}


def ids(checks):
    return [c.id for c in checks]


class Plan(unittest.TestCase):
    def test_all_canaries_tamper_on_recon_off(self):
        checks = e2e.plan_checks(CFG, "run1")
        got = ids(checks)
        for expected in ("pipeline-listener", "pipeline-alarm", "s3-get", "s3-list", "s3-ua-quote", "ddb-partiql",
                         "lambda-invoke-qualified", "s3-tamper", "ddb-tamper", "lambda-tamper", "trail-tamper",
                         "ddb-recon", "negative-log-bucket"):
            self.assertIn(expected, got)
        self.assertNotIn("lambda-recon", got)
        self.assertNotIn("trail-recon", got)
        ddb_recon = next(c for c in checks if c.id == "ddb-recon")
        self.assertEqual((ddb_recon.group, ddb_recon.expect_alert), ("negative", False))
        groups = [c.group for c in checks]
        self.assertEqual(groups, sorted(groups, key=e2e.GROUPS.index), "reads must run before config updates")

    def test_recon_on(self):
        checks = e2e.plan_checks(dict(CFG, alert_on_recon=True), "run1")
        recon = {c.id: c for c in checks if c.group == "recon"}
        self.assertEqual(set(recon), {"ddb-recon", "lambda-recon", "trail-recon"})
        self.assertTrue(all(c.expect_alert and c.needs == "management-read" for c in recon.values()))

    def test_tamper_off_and_partial_canaries(self):
        checks = e2e.plan_checks(dict(CFG, alert_on_tampering=False, dynamodb=None, **{"lambda": None}), "run1")
        self.assertFalse([c for c in checks if c.group == "tamper"])
        self.assertFalse([c for c in checks if c.id.startswith(("ddb-", "lambda-"))])
        self.assertIn("s3-get", ids(checks))

    def test_group_filter(self):
        checks = e2e.plan_checks(CFG, "run1", groups=("access",))
        self.assertEqual({c.group for c in checks}, {"access"})

    def test_every_check_has_an_action(self):
        self.assertTrue(all(callable(c.action) for c in e2e.plan_checks(dict(CFG, alert_on_recon=True), "r")))


def alert(*events, subject="HoneyTrail: S3 canary accessed by eve (role Admin) from 1.2.3.4"):
    doc = {"source": "honeytrail", "summary": "S3 canary accessed", "actor": {}, "source_ip": "1.2.3.4",
           "first_seen": "t", "last_seen": "t", "count": len(events), "events": list(events)}
    return subject, json.dumps(doc)


class Matching(unittest.TestCase):
    def setUp(self):
        self.get = e2e.Check("s3-get", "access", "", event_name="GetObject", resource="bucket-a", request_id="REQ1")
        self.ua = e2e.Check("s3-ua", "access", "", event_name="GetObject", resource="bucket-a", request_id="REQ2")
        self.tamper = e2e.Check("lambda-tamper", "tamper", "", event_name="UpdateFunctionConfiguration",
                                resource="GetAccessKeyForBackups", request_id="REQ9")
        self.neg = e2e.Check("neg", "negative", "", expect_alert=False, event_name="ListObjects",
                             resource="log-bucket", request_id="REQ3")
        self.probe = e2e.Check("pipeline-listener", "pipeline", "", token="e2e-run-x")
        self.checks = [self.get, self.ua, self.tamper, self.neg, self.probe]

    def test_envelope_parsing(self):
        body = json.dumps({"Type": "Notification", "Subject": "S", "Message": "M"})
        self.assertEqual(e2e.parse_notification(body), ("S", "M"))
        self.assertEqual(e2e.parse_notification("plain text"), (None, "plain text"))

    def test_one_alert_matches_every_event_inside(self):
        subject, message = alert({"eventName": "GetObject", "requestID": "REQ2"},
                                 {"eventName": "GetObject", "requestID": "REQ1"},
                                 {"eventName": "PreflightRequest", "requestID": "OTHER", "userAgent": "Mozilla"})
        matched, rest = e2e.match_alerts(subject, message, self.checks)
        self.assertEqual([(c.id, how) for c, how, _ in matched], [("s3-ua", "request-id"), ("s3-get", "request-id")])
        self.assertEqual([r["event"] for r in rest], ["PreflightRequest OTHER"])

    def test_loose_match_handles_lambda_version_suffix(self):
        subject, message = alert({"eventName": "UpdateFunctionConfiguration20150331v2", "requestID": "X",
                                  "requestParameters": {"functionName": "GetAccessKeyForBackups"}})
        matched, _ = e2e.match_alerts(subject, message, self.checks)
        self.assertEqual([(c.id, how) for c, how, _ in matched], [("lambda-tamper", "event-name")])

    def test_negative_controls_only_match_by_request_id(self):
        _, message = alert({"eventName": "ListObjects", "requestID": "X", "resources": [{"ARN": "arn:aws:s3:::log-bucket"}]})
        self.assertEqual(e2e.match_alerts("s", message, self.checks)[0], [])
        _, message = alert({"eventName": "ListObjects", "requestID": "REQ3"})
        self.assertIs(e2e.match_alerts("s", message, self.checks)[0][0][0], self.neg)

    def test_plain_messages_match_by_token(self):
        matched, _ = e2e.match_alerts("start", "A HoneyTrail end-to-end test (e2e-run-x) starts now", self.checks)
        self.assertEqual([(c.id, how) for c, how, _ in matched], [("pipeline-listener", "token")])
        matched, rest = e2e.match_alerts("ALARM: other", "unrelated", self.checks)
        self.assertEqual((matched, len(rest)), ([], 1))

    def test_already_matched_checks_are_skipped(self):
        self.get.status = "ALERTED"
        _, message = alert({"eventName": "GetObject", "requestID": "REQ1"})
        self.assertEqual(e2e.match_alerts("s", message, self.checks)[0], [])


class Verdicts(unittest.TestCase):
    def run_one(self, check, mgmt=None):
        return e2e.finalize([check], mgmt or {"write": True, "read": True}, 600)[0]

    def test_positive(self):
        self.assertEqual(self.run_one(e2e.Check("a", "access", "", status="ALERTED")).status, "PASS")
        self.assertEqual(self.run_one(e2e.Check("a", "access", "")).status, "FAIL")

    def test_negative(self):
        self.assertEqual(self.run_one(e2e.Check("n", "negative", "", expect_alert=False)).status, "PASS")
        self.assertEqual(self.run_one(e2e.Check("n", "negative", "", expect_alert=False, status="ALERTED")).status, "FAIL")

    def test_management_dependency(self):
        c = e2e.Check("t", "tamper", "", needs="management")
        self.assertEqual(self.run_one(c, {"write": False, "read": False}).status, "SKIP")
        c = e2e.Check("t", "tamper", "", needs="management")
        done = self.run_one(c, {"write": None, "read": None})
        self.assertEqual(done.status, "FAIL")
        self.assertTrue(any("could not confirm" in n for n in done.notes))
        c = e2e.Check("r", "recon", "", needs="management-read")
        self.assertEqual(self.run_one(c, {"write": True, "read": False}).status, "SKIP")

    def test_notes_escalate(self):
        c = e2e.Check("a", "access", "", status="ALERTED", notes=["WARN: odd subject"])
        self.assertEqual(self.run_one(c).status, "WARN")
        c = e2e.Check("a", "access", "", status="ALERTED", notes=["FAIL: decoy crashed"])
        self.assertEqual(self.run_one(c).status, "FAIL")


class Formats(unittest.TestCase):
    def test_good_alert(self):
        subject, message = alert({"eventName": "GetObject", "userAgent": f"Boto3 {e2e.UA_PROBE}"})
        doc = e2e.alert_document(message)
        c = e2e.Check("s3-ua-quote", "access", "")
        self.assertEqual(e2e.alert_format_notes(subject, doc, doc["events"][0], c), [])

    def test_problems_are_reported(self):
        _, message = alert({"eventName": "GetObject", "userAgent": "Boto3"})
        doc = e2e.alert_document(message)
        del doc["summary"]
        notes = e2e.alert_format_notes("AWS Notification Message", doc, doc["events"][0], e2e.Check("s3-ua-quote", "access", ""))
        self.assertEqual(len(notes), 3)

    def test_only_honeytrail_documents_are_parsed(self):
        self.assertIsNone(e2e.alert_document("plain text"))
        self.assertIsNone(e2e.alert_document(json.dumps({"AlarmName": "x"})))
        self.assertIsNotNone(e2e.alert_document(alert({"eventName": "GetObject"})[1]))


class ManagementCoverage(unittest.TestCase):
    def test_classic_selectors(self):
        self.assertEqual(e2e.management_coverage({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}), (True, True))
        self.assertEqual(e2e.management_coverage({"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]}), (True, False))
        self.assertEqual(e2e.management_coverage({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]}), (False, False))

    def test_advanced_selectors(self):
        mgmt = {"Field": "eventCategory", "Equals": ["Management"]}
        self.assertEqual(e2e.management_coverage({"AdvancedEventSelectors": [{"FieldSelectors": [mgmt]}]}), (True, True))
        ro = {"Field": "readOnly", "Equals": ["false"]}
        self.assertEqual(e2e.management_coverage({"AdvancedEventSelectors": [{"FieldSelectors": [mgmt, ro]}]}), (True, False))
        data = {"Field": "eventCategory", "Equals": ["Data"]}
        self.assertEqual(e2e.management_coverage({"AdvancedEventSelectors": [{"FieldSelectors": [data]}]}), (False, False))


if __name__ == "__main__":
    unittest.main()
