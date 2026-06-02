# ============================================================
# CyberSOC Simulator - Configuration Settings
# ============================================================
# Adjust these values to control how the simulator behaves.
# No need to touch any other file for basic configuration.

import os

# ------------------------------------------------------------------
# LOG FILE PATH
# ------------------------------------------------------------------
LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "logs")
LOG_FILE = os.path.join(LOG_DIR, "security_events.log")

# ------------------------------------------------------------------
# SIMULATION SPEED
# ------------------------------------------------------------------
# How many seconds to wait between generating each event.
# Lower = faster simulation.  Set to 0 for maximum speed.
EVENT_INTERVAL_SECONDS = 0

# ------------------------------------------------------------------
# EVENT MIX  (must add up roughly to 100)
# ------------------------------------------------------------------
# Probability weights for each event type.
EVENT_WEIGHTS = {
    "successful_login":         35,
    "failed_login":             30,
    "brute_force":              10,
    "suspicious_ip":            10,
    "privilege_escalation":      8,
    "account_lockout":           7,
}

# ------------------------------------------------------------------
# BRUTE-FORCE DETECTION SETTINGS
# ------------------------------------------------------------------
# If a single IP produces this many failed logins within the window
# (in seconds), an ALERT event is generated automatically.
BRUTE_FORCE_THRESHOLD  = 5      # failed attempts
BRUTE_FORCE_WINDOW_SEC = 60     # detection window in seconds

# ------------------------------------------------------------------
# REALISTIC USER / IP POOLS
# ------------------------------------------------------------------
USERNAMES = [
    "admin", "jsmith", "mwilliams", "rjohnson", "lbrown",
    "tlee", "kdavis", "pmartin", "swilson", "amoore",
    "root", "svc_backup", "svc_deploy", "helpdesk", "guest",
    "dbadmin", "webadmin", "sysadmin", "testuser", "developer",
]

LEGITIMATE_IPS = [
    "192.168.1.10", "192.168.1.20", "192.168.1.30",
    "192.168.1.40", "192.168.1.50", "10.0.0.5",
    "10.0.0.10",    "10.0.0.15",    "172.16.0.5",
    "172.16.0.10",
]

SUSPICIOUS_IPS = [
    "45.33.32.156",  "198.20.69.74",  "80.82.77.33",
    "89.248.167.131","185.220.101.45","194.165.16.5",
    "45.142.212.100","91.108.4.0",    "103.75.190.4",
    "162.247.74.200","5.188.206.14",  "77.247.181.163",
]

# ------------------------------------------------------------------
# HOSTNAME POOL
# ------------------------------------------------------------------
HOSTNAMES = [
    "WS-FINANCE-01", "WS-HR-02",      "WS-IT-03",
    "WS-MGMT-04",    "SRV-DC-01",     "SRV-WEB-01",
    "SRV-DB-01",     "SRV-MAIL-01",   "WS-SALES-05",
    "WS-OPS-06",
]

# ------------------------------------------------------------------
# SEVERITY LEVELS
# ------------------------------------------------------------------
SEVERITY = {
    "successful_login":      "INFO",
    "failed_login":          "WARNING",
    "brute_force":           "HIGH",
    "suspicious_ip":         "MEDIUM",
    "privilege_escalation":  "CRITICAL",
    "account_lockout":       "HIGH",
    "alert_brute_force":     "CRITICAL",
}