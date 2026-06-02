"""
threat_detector.py
==================
Real-time in-process threat detection engine.

Currently implements:
  • Brute-Force Detection  – fires an ALERT when a single source IP
    exceeds BRUTE_FORCE_THRESHOLD failed logins inside
    BRUTE_FORCE_WINDOW_SEC seconds.

The detector is intentionally stateless between runs so it works
correctly whether the simulator is restarted or runs continuously.
"""

import time
import sys
import os
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from config.settings import BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW_SEC


class ThreatDetector:
    """
    Sliding-window brute-force detector.

    Usage
    -----
    detector = ThreatDetector()

    # Feed every event through the detector:
    alert = detector.process_event(event_dict)
    if alert:
        # alert is a dict describing the brute-force finding
        log_writer.write(alert)
    """

    def __init__(self):
        # ip -> list of (timestamp_float, username) tuples
        self._failed_login_times: dict[str, list] = defaultdict(list)

        # Track IPs we already alerted on to avoid duplicate alerts
        # within the same window
        self._alerted_ips: set[str] = set()

    # ──────────────────────────────────────────────────────────────
    # PUBLIC
    # ──────────────────────────────────────────────────────────────

    def process_event(self, event: dict) -> dict | None:
        """
        Analyse a single event.

        Returns an alert dict if a brute-force threshold is crossed,
        otherwise returns None.
        """
        if event.get("event_type") == "failed_login":
            return self._check_brute_force(event)
        return None

    def reset(self):
        """Clear all state (useful in tests)."""
        self._failed_login_times.clear()
        self._alerted_ips.clear()

    # ──────────────────────────────────────────────────────────────
    # PRIVATE
    # ──────────────────────────────────────────────────────────────

    def _check_brute_force(self, event: dict) -> dict | None:
        """
        Sliding-window counter per source IP.

        Evicts entries older than BRUTE_FORCE_WINDOW_SEC, then checks
        whether the remaining count exceeds the threshold.
        """
        src_ip   = event.get("src_ip", "unknown")
        username = event.get("username", "unknown")
        now      = time.time()

        # Append new failure record
        self._failed_login_times[src_ip].append((now, username))

        # Evict stale records outside the sliding window
        window_start = now - BRUTE_FORCE_WINDOW_SEC
        self._failed_login_times[src_ip] = [
            (ts, u)
            for ts, u in self._failed_login_times[src_ip]
            if ts >= window_start
        ]

        current_count = len(self._failed_login_times[src_ip])

        # Fire alert if threshold crossed AND not already alerted recently
        if current_count >= BRUTE_FORCE_THRESHOLD:
            if src_ip not in self._alerted_ips:
                self._alerted_ips.add(src_ip)

                # Build and return the alert event (caller will log it)
                from src.log_generator import build_alert_brute_force
                alert = build_alert_brute_force(
                    src_ip=src_ip,
                    username=username,
                    count=current_count,
                )
                return alert

        # If count drops back below threshold (new window), allow re-alerting
        elif src_ip in self._alerted_ips and current_count < BRUTE_FORCE_THRESHOLD:
            self._alerted_ips.discard(src_ip)

        return None

    # ──────────────────────────────────────────────────────────────
    # STATS (useful for dashboard / debug)
    # ──────────────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        """Return a snapshot of current detector state."""
        now          = time.time()
        window_start = now - BRUTE_FORCE_WINDOW_SEC
        active = {
            ip: len([t for t, _ in records if t >= window_start])
            for ip, records in self._failed_login_times.items()
        }
        return {
            "tracked_ips":  len(active),
            "alerted_ips":  list(self._alerted_ips),
            "ip_fail_counts": active,
            "threshold":    BRUTE_FORCE_THRESHOLD,
            "window_sec":   BRUTE_FORCE_WINDOW_SEC,
        }