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
    "enrich_alerts": True, "alert_on_tampering": True, "alert_on_recon": False,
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


class Matching(unittest.TestCase):
    def setUp(self):
        self.get = e2e.Check("s3-get", "access", "", event_name="GetObject", resource="bucket-a", request_id="REQ1")
        self.ua = e2e.Check("s3-ua", "access", "", event_name="GetObject", resource="bucket-a", request_id="REQ2")
        self.neg = e2e.Check("neg", "negative", "", expect_alert=False, event_name="ListObjects",
                             resource="log-bucket", request_id="REQ3")
        self.probe = e2e.Check("pipeline-listener", "pipeline", "", token="e2e-run-x")
        self.checks = [self.get, self.ua, self.neg, self.probe]

    def test_envelope_parsing(self):
        body = json.dumps({"Type": "Notification", "Subject": "S", "Message": "M"})
        self.assertEqual(e2e.parse_notification(body), ("S", "M"))
        self.assertEqual(e2e.parse_notification("plain text"), (None, "plain text"))

    def test_request_id_wins(self):
        c, how = e2e.match_alert("HoneyTrail: GetObject on bucket-a/x (Success)", "Request ID: REQ2", self.checks)
        self.assertEqual((c.id, how), ("s3-ua", "request-id"))

    def test_token(self):
        c, how = e2e.match_alert("start", "A HoneyTrail end-to-end test (e2e-run-x) starts now", self.checks)
        self.assertEqual((c.id, how), ("pipeline-listener", "token"))

    def test_loose_match_only_for_expected_alerts(self):
        c, how = e2e.match_alert(None, "GetObject bucket-a", self.checks)
        self.assertEqual((c.id, how), ("s3-get", "event-name"))
        c, _ = e2e.match_alert(None, "ListObjects log-bucket", self.checks)
        self.assertIsNone(c, "a negative control must only match by request ID")

    def test_negative_matched_by_request_id(self):
        c, _ = e2e.match_alert(None, "Request ID: REQ3", self.checks)
        self.assertIs(c, self.neg)

    def test_already_matched_checks_are_skipped(self):
        self.get.status = "ALERTED"
        c, _ = e2e.match_alert(None, "Request ID: REQ1", self.checks)
        self.assertIsNone(c)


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
    def test_enriched(self):
        c = e2e.Check("s3-ua-quote", "access", "")
        good = f"Source IP: 1.2.3.4\nUser agent: Boto3 {e2e.UA_PROBE}\nRaw CloudTrail record:"
        self.assertEqual(e2e.alert_format_notes(True, "HoneyTrail: GetObject on b (Success)", good, c), [])
        notes = e2e.alert_format_notes(True, "AWS Notification Message", "Source IP: x", c)
        self.assertEqual(len(notes), 3)

    def direct(self, **fields):
        doc = {"HoneyTrail canary alert": "ht-e2e-canary-access", "Event": "GetObject (s3.amazonaws.com)",
               "Source IP": "1.2.3.4", "User agent": "aws-cli", **fields}
        return json.dumps(doc, indent=2)

    def test_direct_ok(self):
        self.assertEqual(e2e.alert_format_notes(False, None, self.direct(), e2e.Check("a", "access", "")), [])

    def test_direct_flags_quoted_string_format(self):
        notes = e2e.alert_format_notes(False, None, '"HoneyTrail canary alert\\n\\nEvent: GetObject"', e2e.Check("a", "access", ""))
        self.assertEqual(notes, ["WARN: alert text does not look like the HoneyTrail template"])
        notes = e2e.alert_format_notes(False, None, "plain text", e2e.Check("a", "access", ""))
        self.assertEqual(notes, ["WARN: direct alert is not the expected JSON document"])

    def test_direct_user_agent_probe_is_compared_unescaped(self):
        c = e2e.Check("s3-ua-quote", "access", "")
        self.assertEqual(e2e.alert_format_notes(False, None, self.direct(**{"User agent": f"Boto3 {e2e.UA_PROBE}"}), c), [])
        self.assertEqual(len(e2e.alert_format_notes(False, None, self.direct(**{"User agent": "Boto3"}), c)), 1)

    def test_direct_reports_empty_and_unfilled_fields(self):
        notes = e2e.alert_format_notes(False, None, self.direct(**{"Access key": "", "Identity": "AWSService <who>"}),
                                       e2e.Check("a", "access", ""))
        self.assertEqual(notes, ["WARN: placeholders not filled: Identity", "INFO: empty in this event: Access key"])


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
