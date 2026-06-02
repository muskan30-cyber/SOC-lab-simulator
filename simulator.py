"""
simulator.py
============
Main entry-point for the CyberSOC Simulator.

Run directly:
    python simulator.py                        # run forever
    python simulator.py --events 500           # stop after 500 events
    python simulator.py --events 200 --quiet   # no console output
    python simulator.py --seed 1000            # pre-seed 1000 historic events first

How it works
------------
1. Initialise LogWriter  → ensures log directory/file exist
2. Initialise ThreatDetector  → in-memory sliding-window engine
3. Enter the main loop:
      a. Generate a random security event
      b. Write it to the log file
      c. Feed it to the ThreatDetector
      d. If an alert fires, write the alert event too
      e. Sleep EVENT_INTERVAL_SECONDS
      f. Print running stats every STATS_EVERY events
"""

import sys
import os
import time
import argparse
import signal

# Allow running from the project root
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config.settings import EVENT_INTERVAL_SECONDS
from src.log_generator import generate_event
from src.log_writer    import LogWriter
from src.threat_detector import ThreatDetector


# ──────────────────────────────────────────────────────────────────
# CONSTANTS
# ──────────────────────────────────────────────────────────────────

STATS_EVERY = 50   # print a summary line every N events


# ──────────────────────────────────────────────────────────────────
# GRACEFUL SHUTDOWN
# ──────────────────────────────────────────────────────────────────

_running = True

def _handle_sigint(sig, frame):
    global _running
    print("\n\n[Simulator] Ctrl+C received – shutting down gracefully…")
    _running = False

signal.signal(signal.SIGINT, _handle_sigint)


# ──────────────────────────────────────────────────────────────────
# SEED HELPER
# ──────────────────────────────────────────────────────────────────

def seed_historic_events(writer: LogWriter, detector: ThreatDetector,
                          count: int) -> None:
    """
    Write `count` historic events quickly (no sleep) before entering
    the live simulation loop.  Useful for populating Splunk dashboards
    immediately after setup.
    """
    print(f"\n[Simulator] Seeding {count} historic events (no delay)…")
    for i in range(count):
        event = generate_event()
        writer.write(event)
        alert = detector.process_event(event)
        if alert:
            writer.write(alert)
        if (i + 1) % 100 == 0:
            print(f"  … {i + 1}/{count} events seeded")
    print(f"[Simulator] Seeding complete.\n")


# ──────────────────────────────────────────────────────────────────
# MAIN SIMULATION LOOP
# ──────────────────────────────────────────────────────────────────

def run(max_events: int = 0, quiet: bool = False,
        seed: int = 0, interval: float = EVENT_INTERVAL_SECONDS) -> None:
    """
    Run the simulator.

    Parameters
    ----------
    max_events : int
        Stop after this many live events (0 = run forever).
    quiet : bool
        Suppress per-event console output.
    seed : int
        Number of historic events to generate before going live.
    interval : float
        Seconds to sleep between live events.
    """
    global _running

    writer   = LogWriter(echo_console=not quiet)
    detector = ThreatDetector()

    print("=" * 60)
    print("  CyberSOC Simulator  –  Automated Threat Detection")
    print("=" * 60)
    print(f"  Log file  : {writer.log_path}")
    print(f"  Interval  : {interval}s between events")
    print(f"  Max events: {'unlimited' if max_events == 0 else max_events}")
    print(f"  Seed      : {seed} historic events")
    print("  Press Ctrl+C to stop\n")

    if seed > 0:
        seed_historic_events(writer, detector, seed)

    event_count = 0

    while _running:
        if max_events > 0 and event_count >= max_events:
            print(f"\n[Simulator] Reached limit of {max_events} events. Stopping.")
            break

        # ── Generate & write event ──────────────────────────────
        event = generate_event()
        writer.write(event)
        event_count += 1

        # ── Run threat detection ────────────────────────────────
        alert = detector.process_event(event)
        if alert:
            writer.write(alert)
            event_count += 1  # alert counts as an event

        # ── Periodic stats ──────────────────────────────────────
        if event_count % STATS_EVERY == 0:
            stats  = writer.get_stats()
            dstats = detector.get_stats()
            print(
                f"\n  ── Stats @ {event_count} events ──\n"
                f"  Total written : {stats['events_written']}\n"
                f"  Alerts fired  : {stats['alerts_written']}\n"
                f"  Log size      : {stats['file_size_kb']} KB\n"
                f"  Tracked IPs   : {dstats['tracked_ips']}\n"
                f"  Currently alerted IPs: {dstats['alerted_ips']}\n"
            )

        time.sleep(interval)

    # ── Final summary ───────────────────────────────────────────
    stats = writer.get_stats()
    print("\n" + "=" * 60)
    print("  Final Summary")
    print("=" * 60)
    print(f"  Events written : {stats['events_written']}")
    print(f"  Alerts fired   : {stats['alerts_written']}")
    print(f"  Log file       : {stats['log_file']}")
    print(f"  File size      : {stats['file_size_kb']} KB")
    print("=" * 60 + "\n")


# ──────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────

def _parse_args():
    p = argparse.ArgumentParser(
        description="CyberSOC Simulator – generates realistic security logs"
    )
    p.add_argument(
        "--events", type=int, default=0,
        help="Stop after N live events (default: 0 = run forever)"
    )
    p.add_argument(
        "--quiet", action="store_true",
        help="Suppress per-event console output"
    )
    p.add_argument(
        "--seed", type=int, default=0,
        help="Pre-generate N historic events before going live"
    )
    p.add_argument(
        "--interval", type=float, default=EVENT_INTERVAL_SECONDS,
        help=f"Seconds between events (default: {EVENT_INTERVAL_SECONDS})"
    )
    return p.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    run(
        max_events = args.events,
        quiet      = args.quiet,
        seed       = args.seed,
        interval   = args.interval,
    )