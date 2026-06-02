"""
analyze_logs.py
===============
Offline log analysis tool.  Reads the generated log file and prints
a comprehensive threat intelligence summary to the terminal.

Run with:
    python analyze_logs.py
    python analyze_logs.py --file logs/security_events.log
    python analyze_logs.py --top 20
"""

import json
import os
import sys
import argparse
from collections import Counter, defaultdict
from datetime import datetime

sys.path.insert(0, os.path.dirname(__file__))
from config.settings import LOG_FILE


# ──────────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────────

def load_events(log_path: str) -> list[dict]:
    events = []
    if not os.path.exists(log_path):
        print(f"[ERROR] Log file not found: {log_path}")
        print("Run the simulator first: python simulator.py --events 200")
        sys.exit(1)

    with open(log_path, encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"[WARN] Skipping malformed JSON at line {i}")
    return events


def header(title: str) -> None:
    width = 60
    print("\n" + "═" * width)
    print(f"  {title}")
    print("═" * width)


def table_row(label: str, value, width: int = 35) -> None:
    print(f"  {label:<{width}} {value}")


# ──────────────────────────────────────────────────────────────────
# ANALYSIS FUNCTIONS
# ──────────────────────────────────────────────────────────────────

def event_type_summary(events: list[dict]) -> dict:
    return Counter(e.get("event_type", "unknown") for e in events)


def severity_summary(events: list[dict]) -> dict:
    return Counter(e.get("severity", "UNKNOWN") for e in events)


def top_failed_login_ips(events: list[dict], top_n: int = 10) -> list:
    failed = [e for e in events if e.get("event_type") == "failed_login"]
    c = Counter(e.get("src_ip", "?") for e in failed)
    return c.most_common(top_n)


def top_targeted_users(events: list[dict], top_n: int = 10) -> list:
    failed = [
        e for e in events
        if e.get("event_type") in ("failed_login", "brute_force", "account_lockout")
    ]
    c = Counter(e.get("username", "?") for e in failed)
    return c.most_common(top_n)


def alert_summary(events: list[dict]) -> list:
    return [e for e in events if e.get("event_type", "").startswith("alert")]


def privilege_escalation_events(events: list[dict]) -> list:
    return [e for e in events if e.get("event_type") == "privilege_escalation"]


def suspicious_ip_events(events: list[dict]) -> list:
    return [e for e in events if e.get("event_type") == "suspicious_ip"]


def time_range(events: list[dict]) -> tuple[str, str]:
    timestamps = [e.get("timestamp", "") for e in events if e.get("timestamp")]
    if not timestamps:
        return "N/A", "N/A"
    timestamps.sort()
    return timestamps[0], timestamps[-1]


def success_vs_fail_ratio(events: list[dict]) -> tuple[int, int]:
    success = sum(1 for e in events if e.get("event_type") == "successful_login")
    failure = sum(1 for e in events if e.get("event_type") == "failed_login")
    return success, failure


# ──────────────────────────────────────────────────────────────────
# MAIN REPORT
# ──────────────────────────────────────────────────────────────────

def run_analysis(log_path: str = LOG_FILE, top_n: int = 10) -> None:
    print("\n" + "═" * 60)
    print("  CyberSOC Simulator  –  Log Analysis Report")
    print("═" * 60)
    print(f"  Source: {log_path}")

    events = load_events(log_path)

    if not events:
        print("[ERROR] Log file is empty. Run the simulator first.")
        sys.exit(1)

    # ── Overview ────────────────────────────────────────────────
    header("OVERVIEW")
    t_start, t_end = time_range(events)
    succ, fail = success_vs_fail_ratio(events)
    ratio = round(fail / succ, 2) if succ else "N/A"

    table_row("Total events loaded:", len(events))
    table_row("Earliest event:", t_start[:19])
    table_row("Latest event:",   t_end[:19])
    table_row("Successful logins:", succ)
    table_row("Failed logins:",     fail)
    table_row("Fail/Success ratio:", ratio)

    # ── Event type breakdown ─────────────────────────────────────
    header("EVENT TYPE BREAKDOWN")
    for etype, count in sorted(event_type_summary(events).items(),
                                key=lambda x: x[1], reverse=True):
        bar = "█" * (count // max(1, len(events) // 40))
        print(f"  {etype:<28} {count:>5}  {bar}")

    # ── Severity breakdown ───────────────────────────────────────
    header("SEVERITY BREAKDOWN")
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "WARNING", "INFO"]
    sev_counts = severity_summary(events)
    for sev in sev_order:
        count = sev_counts.get(sev, 0)
        print(f"  {sev:<12} {count:>5}")

    # ── Brute-force alerts ───────────────────────────────────────
    alerts = alert_summary(events)
    header(f"AUTOMATED BRUTE-FORCE ALERTS  ({len(alerts)} fired)")
    if alerts:
        for a in alerts[:10]:
            print(f"  [{a.get('timestamp','')[:19]}] "
                  f"src={a.get('src_ip','?')} "
                  f"user={a.get('username','?')} "
                  f"count={a.get('failed_count','?')}")
    else:
        print("  No alerts detected (run longer or lower threshold in settings.py)")

    # ── Top attacker IPs ─────────────────────────────────────────
    header(f"TOP {top_n} ATTACKER IPs (by failed login count)")
    for ip, count in top_failed_login_ips(events, top_n):
        print(f"  {ip:<20} {count:>5} failed logins")

    # ── Most targeted accounts ───────────────────────────────────
    header(f"TOP {top_n} MOST TARGETED ACCOUNTS")
    for user, count in top_targeted_users(events, top_n):
        print(f"  {user:<20} {count:>5} attack events")

    # ── Privilege escalation ─────────────────────────────────────
    priv_events = privilege_escalation_events(events)
    header(f"PRIVILEGE ESCALATION ATTEMPTS  ({len(priv_events)} total)")
    for e in priv_events[:8]:
        print(f"  [{e.get('timestamp','')[:19]}] "
              f"user={e.get('username','?')} "
              f"type={e.get('escalation_type','?')} "
              f"target={e.get('target_privilege','?')}")

    # ── Suspicious IPs ───────────────────────────────────────────
    susp_events = suspicious_ip_events(events)
    susp_ips    = Counter(e.get("src_ip") for e in susp_events)
    header(f"SUSPICIOUS IP ACTIVITY  ({len(susp_events)} events, "
           f"{len(susp_ips)} unique IPs)")
    for ip, count in susp_ips.most_common(top_n):
        print(f"  {ip:<20} {count:>5} events")

    print("\n" + "═" * 60)
    print("  Analysis complete.")
    print("═" * 60 + "\n")


# ──────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Analyse CyberSOC Simulator logs offline"
    )
    parser.add_argument(
        "--file", default=LOG_FILE,
        help=f"Path to log file (default: {LOG_FILE})"
    )
    parser.add_argument(
        "--top", type=int, default=10,
        help="Number of top entries to show in each ranked table (default: 10)"
    )
    args = parser.parse_args()
    run_analysis(log_path=args.file, top_n=args.top)