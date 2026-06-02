"""
test_simulator.py
=================
Unit tests for CyberSOC Simulator components.

Run with:
    python -m pytest tests/test_simulator.py -v
  or simply:
    python tests/test_simulator.py
"""

import sys
import os
import json
import tempfile
import unittest

# Allow imports from project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.log_generator  import (
    generate_event, event_to_json_line,
    build_successful_login, build_failed_login,
    build_brute_force, build_suspicious_ip,
    build_privilege_escalation, build_account_lockout,
    build_alert_brute_force,
)
from src.threat_detector import ThreatDetector
from src.log_writer      import LogWriter


# ──────────────────────────────────────────────────────────────────
# LOG GENERATOR TESTS
# ──────────────────────────────────────────────────────────────────

class TestLogGenerator(unittest.TestCase):

    def _assert_base_fields(self, event: dict, expected_type: str):
        """Check every event has the required base fields."""
        required = ["timestamp", "event_type", "severity",
                    "username", "src_ip", "status", "message"]
        for field in required:
            self.assertIn(field, event, f"Missing field: {field}")
        self.assertEqual(event["event_type"], expected_type)
        self.assertTrue(event["timestamp"].endswith("Z"))

    def test_successful_login(self):
        e = build_successful_login()
        self._assert_base_fields(e, "successful_login")
        self.assertEqual(e["status"], "SUCCESS")
        self.assertEqual(e["severity"], "INFO")

    def test_failed_login(self):
        e = build_failed_login()
        self._assert_base_fields(e, "failed_login")
        self.assertEqual(e["status"], "FAILURE")
        self.assertEqual(e["severity"], "WARNING")

    def test_brute_force(self):
        e = build_brute_force()
        self._assert_base_fields(e, "brute_force")
        self.assertEqual(e["status"], "ATTACK")
        self.assertGreater(e["attempt_count"], 0)

    def test_suspicious_ip(self):
        e = build_suspicious_ip()
        self._assert_base_fields(e, "suspicious_ip")
        self.assertIn("threat_intel", e)
        self.assertIn("country", e)

    def test_privilege_escalation(self):
        e = build_privilege_escalation()
        self._assert_base_fields(e, "privilege_escalation")
        self.assertEqual(e["status"], "ESCALATION")
        self.assertIn("escalation_type", e)
        self.assertIn("target_privilege", e)

    def test_account_lockout(self):
        e = build_account_lockout()
        self._assert_base_fields(e, "account_lockout")
        self.assertEqual(e["status"], "LOCKED")

    def test_alert_brute_force(self):
        e = build_alert_brute_force("1.2.3.4", "admin", 10)
        self.assertEqual(e["event_type"], "alert_brute_force")
        self.assertEqual(e["severity"], "CRITICAL")
        self.assertEqual(e["src_ip"], "1.2.3.4")
        self.assertEqual(e["failed_count"], 10)

    def test_generate_event_random(self):
        """generate_event() should produce all event types over 500 trials."""
        types_seen = set()
        for _ in range(500):
            e = generate_event()
            types_seen.add(e["event_type"])
        expected = {
            "successful_login", "failed_login", "brute_force",
            "suspicious_ip", "privilege_escalation", "account_lockout",
        }
        self.assertEqual(types_seen, expected)

    def test_generate_event_forced_type(self):
        for etype in [
            "successful_login", "failed_login", "brute_force",
            "suspicious_ip", "privilege_escalation", "account_lockout",
        ]:
            e = generate_event(event_type=etype)
            self.assertEqual(e["event_type"], etype)

    def test_event_to_json_line(self):
        e    = build_successful_login()
        line = event_to_json_line(e)
        self.assertIsInstance(line, str)
        parsed = json.loads(line)
        self.assertEqual(parsed["event_type"], "successful_login")


# ──────────────────────────────────────────────────────────────────
# THREAT DETECTOR TESTS
# ──────────────────────────────────────────────────────────────────

class TestThreatDetector(unittest.TestCase):

    def setUp(self):
        self.detector = ThreatDetector()

    def _make_failed(self, src_ip: str, username: str = "admin") -> dict:
        return {
            "event_type": "failed_login",
            "src_ip":     src_ip,
            "username":   username,
            "severity":   "WARNING",
        }

    def test_no_alert_below_threshold(self):
        """Should return None while count < BRUTE_FORCE_THRESHOLD."""
        from config.settings import BRUTE_FORCE_THRESHOLD
        for i in range(BRUTE_FORCE_THRESHOLD - 1):
            result = self.detector.process_event(
                self._make_failed("10.0.0.1")
            )
            self.assertIsNone(result, f"Unexpected alert at attempt {i + 1}")

    def test_alert_at_threshold(self):
        """Should fire an alert exactly at the threshold."""
        from config.settings import BRUTE_FORCE_THRESHOLD
        alert = None
        for _ in range(BRUTE_FORCE_THRESHOLD):
            alert = self.detector.process_event(
                self._make_failed("10.0.0.2", "admin")
            )
        self.assertIsNotNone(alert, "Expected alert at threshold")
        self.assertEqual(alert["event_type"], "alert_brute_force")
        self.assertEqual(alert["src_ip"],     "10.0.0.2")
        self.assertEqual(alert["severity"],   "CRITICAL")

    def test_no_duplicate_alert(self):
        """Should NOT re-alert for the same IP within the window."""
        from config.settings import BRUTE_FORCE_THRESHOLD
        alerts = []
        for _ in range(BRUTE_FORCE_THRESHOLD * 3):
            r = self.detector.process_event(self._make_failed("10.0.0.3"))
            if r:
                alerts.append(r)
        self.assertEqual(len(alerts), 1, "Expected exactly one alert per window")

    def test_non_failed_events_ignored(self):
        """Successful logins should never trigger brute-force alerts."""
        for _ in range(100):
            r = self.detector.process_event({
                "event_type": "successful_login",
                "src_ip":     "10.0.0.4",
                "username":   "admin",
            })
            self.assertIsNone(r)

    def test_different_ips_independent(self):
        """Each IP should have its own independent counter."""
        from config.settings import BRUTE_FORCE_THRESHOLD
        alerts = {}
        for ip in ["11.0.0.1", "11.0.0.2", "11.0.0.3"]:
            for _ in range(BRUTE_FORCE_THRESHOLD):
                r = self.detector.process_event(self._make_failed(ip))
                if r:
                    alerts[ip] = r
        self.assertEqual(len(alerts), 3)

    def test_get_stats(self):
        stats = self.detector.get_stats()
        self.assertIn("tracked_ips",   stats)
        self.assertIn("alerted_ips",   stats)
        self.assertIn("ip_fail_counts", stats)
        self.assertIn("threshold",     stats)
        self.assertIn("window_sec",    stats)


# ──────────────────────────────────────────────────────────────────
# LOG WRITER TESTS
# ──────────────────────────────────────────────────────────────────

class TestLogWriter(unittest.TestCase):

    def setUp(self):
        self.tmp_dir  = tempfile.mkdtemp()
        self.log_path = os.path.join(self.tmp_dir, "test_security.log")
        self.writer   = LogWriter(log_path=self.log_path, echo_console=False)

    def test_creates_log_file(self):
        event = build_successful_login()
        self.writer.write(event)
        self.assertTrue(os.path.exists(self.log_path))

    def test_json_lines_readable(self):
        events = [build_failed_login() for _ in range(5)]
        for e in events:
            self.writer.write(e)
        with open(self.log_path) as fh:
            lines = [l.strip() for l in fh if l.strip()]
        self.assertEqual(len(lines), 5)
        for line in lines:
            parsed = json.loads(line)
            self.assertEqual(parsed["event_type"], "failed_login")

    def test_write_bulk(self):
        events = [generate_event() for _ in range(20)]
        self.writer.write_bulk(events)
        with open(self.log_path) as fh:
            lines = [l.strip() for l in fh if l.strip()]
        self.assertEqual(len(lines), 20)

    def test_stats(self):
        for _ in range(10):
            self.writer.write(build_successful_login())
        stats = self.writer.get_stats()
        self.assertEqual(stats["events_written"], 10)
        self.assertGreater(stats["file_size_kb"], 0)

    def test_alert_counted_separately(self):
        self.writer.write(build_successful_login())
        self.writer.write(build_alert_brute_force("1.2.3.4", "admin", 5))
        stats = self.writer.get_stats()
        self.assertEqual(stats["events_written"], 2)
        self.assertEqual(stats["alerts_written"], 1)


# ──────────────────────────────────────────────────────────────────
# INTEGRATION TEST
# ──────────────────────────────────────────────────────────────────

class TestIntegration(unittest.TestCase):
    """End-to-end: generate events → detect brute force → write log."""

    def test_full_pipeline(self):
        from config.settings import BRUTE_FORCE_THRESHOLD

        tmp_dir  = tempfile.mkdtemp()
        log_path = os.path.join(tmp_dir, "integration.log")
        writer   = LogWriter(log_path=log_path, echo_console=False)
        detector = ThreatDetector()

        # Generate enough events to trigger at least one brute-force alert
        total_written = 0
        for _ in range(200):
            event = generate_event()
            writer.write(event)
            total_written += 1
            alert = detector.process_event(event)
            if alert:
                writer.write(alert)
                total_written += 1

        # Force a brute-force scenario explicitly
        attacker_ip = "99.99.99.99"
        for _ in range(BRUTE_FORCE_THRESHOLD):
            fe = {
                "event_type": "failed_login",
                "src_ip":     attacker_ip,
                "username":   "admin",
                "severity":   "WARNING",
            }
            writer.write(fe)
            total_written += 1
            alert = detector.process_event(fe)
            if alert:
                writer.write(alert)
                total_written += 1

        # Verify log file has valid JSON lines
        with open(log_path) as fh:
            lines = [l.strip() for l in fh if l.strip()]

        self.assertGreater(len(lines), 0)
        for line in lines:
            parsed = json.loads(line)  # should not raise
            self.assertIn("event_type", parsed)

        # Stats should be consistent
        stats = writer.get_stats()
        self.assertEqual(stats["events_written"], total_written)
        self.assertGreaterEqual(stats["alerts_written"], 1)


# ──────────────────────────────────────────────────────────────────
# RUNNER
# ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    unittest.main(verbosity=2)