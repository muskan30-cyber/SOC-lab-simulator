"""
log_generator.py
================
Generates realistic structured security log events and writes them
to the configured log file in a format Splunk can ingest.

Each event is a single JSON-line, making it easy to:
  - Index directly in Splunk (sourcetype=_json)
  - Parse with Python's json module
  - Read as a plain-text log
"""

import json
import random
import sys
import os
from datetime import datetime, timezone

# Allow running from project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from config.settings import (
    USERNAMES, LEGITIMATE_IPS, SUSPICIOUS_IPS,
    HOSTNAMES, SEVERITY, EVENT_WEIGHTS,
)


# ──────────────────────────────────────────────────────────────────
# HELPER UTILITIES
# ──────────────────────────────────────────────────────────────────

def _now() -> str:
    """Return ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _random_port() -> int:
    """Return a random ephemeral source port."""
    return random.randint(49152, 65535)


def _weighted_choice(weights_dict: dict) -> str:
    """Pick a key from a dict using its value as a probability weight."""
    keys   = list(weights_dict.keys())
    values = list(weights_dict.values())
    return random.choices(keys, weights=values, k=1)[0]


# ──────────────────────────────────────────────────────────────────
# INDIVIDUAL EVENT BUILDERS
# ──────────────────────────────────────────────────────────────────

def build_successful_login() -> dict:
    """Simulate a normal, successful user authentication."""
    user = random.choice(USERNAMES)
    src  = random.choice(LEGITIMATE_IPS)
    return {
        "timestamp":    _now(),
        "event_type":   "successful_login",
        "severity":     SEVERITY["successful_login"],
        "username":     user,
        "src_ip":       src,
        "dest_host":    random.choice(HOSTNAMES),
        "dest_port":    445,
        "src_port":     _random_port(),
        "status":       "SUCCESS",
        "auth_method":  random.choice(["Kerberos", "NTLM", "Password"]),
        "session_id":   f"SES-{random.randint(100000, 999999)}",
        "message":      f"User '{user}' authenticated successfully from {src}",
    }


def build_failed_login() -> dict:
    """Simulate a single failed authentication attempt."""
    user = random.choice(USERNAMES)
    # Mix of internal typos and external guesses
    src  = random.choice(LEGITIMATE_IPS + SUSPICIOUS_IPS)
    return {
        "timestamp":      _now(),
        "event_type":     "failed_login",
        "severity":       SEVERITY["failed_login"],
        "username":       user,
        "src_ip":         src,
        "dest_host":      random.choice(HOSTNAMES),
        "dest_port":      445,
        "src_port":       _random_port(),
        "status":         "FAILURE",
        "failure_reason": random.choice([
            "Bad Password", "Account Disabled",
            "Unknown Username", "Password Expired",
        ]),
        "attempt_count":  random.randint(1, 3),
        "message":        f"Failed login for user '{user}' from {src}",
    }


def build_brute_force(src_ip: str | None = None) -> dict:
    """Simulate a burst of rapid failed logins from one IP."""
    src  = src_ip or random.choice(SUSPICIOUS_IPS)
    user = random.choice(USERNAMES)
    attempts = random.randint(10, 50)
    return {
        "timestamp":      _now(),
        "event_type":     "brute_force",
        "severity":       SEVERITY["brute_force"],
        "username":       user,
        "src_ip":         src,
        "dest_host":      random.choice(HOSTNAMES),
        "dest_port":      445,
        "src_port":       _random_port(),
        "status":         "ATTACK",
        "attempt_count":  attempts,
        "duration_sec":   random.randint(5, 30),
        "message":        (
            f"Brute-force detected: {attempts} failed attempts "
            f"for '{user}' from {src}"
        ),
    }


def build_suspicious_ip() -> dict:
    """Simulate activity from a known-bad IP address."""
    src  = random.choice(SUSPICIOUS_IPS)
    user = random.choice(USERNAMES)
    return {
        "timestamp":   _now(),
        "event_type":  "suspicious_ip",
        "severity":    SEVERITY["suspicious_ip"],
        "username":    user,
        "src_ip":      src,
        "dest_host":   random.choice(HOSTNAMES),
        "dest_port":   random.choice([22, 23, 80, 443, 445, 3389, 8080]),
        "src_port":    _random_port(),
        "status":      "SUSPICIOUS",
        "threat_intel": random.choice([
            "Known Scanner", "Tor Exit Node",
            "Botnet C2",     "Blacklisted Range",
        ]),
        "country":     random.choice([
            "RU", "CN", "KP", "IR", "BR", "UA", "RO",
        ]),
        "message":     (
            f"Connection from threat-intel flagged IP {src} "
            f"targeting user '{user}'"
        ),
    }


def build_privilege_escalation() -> dict:
    """Simulate a user attempting to gain elevated privileges."""
    user = random.choice(USERNAMES)
    src  = random.choice(LEGITIMATE_IPS + SUSPICIOUS_IPS)
    return {
        "timestamp":      _now(),
        "event_type":     "privilege_escalation",
        "severity":       SEVERITY["privilege_escalation"],
        "username":       user,
        "src_ip":         src,
        "dest_host":      random.choice(HOSTNAMES),
        "dest_port":      0,
        "src_port":       0,
        "status":         "ESCALATION",
        "escalation_type": random.choice([
            "sudo su -",
            "RunAs Administrator",
            "Token Impersonation",
            "UAC Bypass",
            "SetUID Exploitation",
        ]),
        "target_privilege": random.choice(["root", "Administrator", "SYSTEM"]),
        "process":        random.choice([
            "powershell.exe", "cmd.exe", "bash", "python3",
        ]),
        "message":        (
            f"PRIVILEGE ESCALATION: '{user}' attempted to escalate "
            f"to elevated rights on {src}"
        ),
    }


def build_account_lockout() -> dict:
    """Simulate an account being locked after too many failures."""
    user = random.choice(USERNAMES)
    src  = random.choice(LEGITIMATE_IPS + SUSPICIOUS_IPS)
    return {
        "timestamp":      _now(),
        "event_type":     "account_lockout",
        "severity":       SEVERITY["account_lockout"],
        "username":       user,
        "src_ip":         src,
        "dest_host":      random.choice(HOSTNAMES),
        "dest_port":      445,
        "src_port":       _random_port(),
        "status":         "LOCKED",
        "lockout_reason": "Exceeded maximum failed login attempts",
        "failed_attempts": random.randint(5, 20),
        "message":        (
            f"Account '{user}' locked out after repeated failures "
            f"from {src}"
        ),
    }


def build_alert_brute_force(src_ip: str, username: str, count: int) -> dict:
    """Auto-generated ALERT when brute-force threshold is crossed."""
    return {
        "timestamp":    _now(),
        "event_type":   "alert_brute_force",
        "severity":     SEVERITY["alert_brute_force"],
        "username":     username,
        "src_ip":       src_ip,
        "dest_host":    "SOC-MONITOR",
        "dest_port":    0,
        "src_port":     0,
        "status":       "ALERT",
        "alert_rule":   "BRUTE_FORCE_DETECTION",
        "failed_count": count,
        "message":      (
            f"[AUTOMATED ALERT] Brute-force threshold exceeded: "
            f"{count} failed logins from {src_ip} targeting '{username}'"
        ),
    }


# ──────────────────────────────────────────────────────────────────
# EVENT DISPATCH TABLE
# ──────────────────────────────────────────────────────────────────

EVENT_BUILDERS = {
    "successful_login":     build_successful_login,
    "failed_login":         build_failed_login,
    "brute_force":          build_brute_force,
    "suspicious_ip":        build_suspicious_ip,
    "privilege_escalation": build_privilege_escalation,
    "account_lockout":      build_account_lockout,
}


# ──────────────────────────────────────────────────────────────────
# PUBLIC API
# ──────────────────────────────────────────────────────────────────

def generate_event(event_type: str | None = None) -> dict:
    """
    Generate a single security event dict.

    Parameters
    ----------
    event_type : str, optional
        Force a specific event type.  If None, one is chosen
        randomly according to EVENT_WEIGHTS in settings.

    Returns
    -------
    dict  – A fully-populated event ready for JSON serialisation.
    """
    if event_type is None:
        event_type = _weighted_choice(EVENT_WEIGHTS)

    builder = EVENT_BUILDERS.get(event_type)
    if builder is None:
        raise ValueError(f"Unknown event type: {event_type!r}")

    return builder()


def event_to_json_line(event: dict) -> str:
    """Serialise an event dict to a single JSON line (no newline)."""
    return json.dumps(event, ensure_ascii=False)