"""
log_writer.py
=============
Handles all file I/O for the CyberSOC Simulator.

Responsibilities:
  • Ensure the log directory exists on startup.
  • Write each event as a JSON-line to the log file.
  • Rotate the log file when it grows beyond MAX_LOG_SIZE_MB.
  • Keep up to MAX_ROTATED_FILES rotated copies.
  • Provide a console echo with ANSI colour-coding by severity.
"""

import json
import os
import sys
import shutil
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from config.settings import LOG_FILE, LOG_DIR


# ──────────────────────────────────────────────────────────────────
# CONSTANTS
# ──────────────────────────────────────────────────────────────────

MAX_LOG_SIZE_MB    = 10          # rotate when file exceeds this size
MAX_ROTATED_FILES  = 5           # keep this many .bak files

# ANSI colour codes for terminal output
COLOURS = {
    "INFO":     "\033[92m",   # green
    "WARNING":  "\033[93m",   # yellow
    "MEDIUM":   "\033[33m",   # dark yellow
    "HIGH":     "\033[91m",   # light red
    "CRITICAL": "\033[31m",   # bold red
    "RESET":    "\033[0m",
}

# Severity → display symbol
SYMBOLS = {
    "INFO":     "✓",
    "WARNING":  "⚠",
    "MEDIUM":   "◆",
    "HIGH":     "✖",
    "CRITICAL": "☠",
}


# ──────────────────────────────────────────────────────────────────
# LOG WRITER CLASS
# ──────────────────────────────────────────────────────────────────

class LogWriter:
    """
    Thread-safe(ish) log writer with optional console echo.

    Parameters
    ----------
    log_path : str
        Path to the output log file.  Defaults to LOG_FILE from settings.
    echo_console : bool
        If True, also print colour-coded events to stdout.
    """

    def __init__(self, log_path: str = LOG_FILE, echo_console: bool = True):
        self.log_path     = log_path
        self.echo_console = echo_console
        self._event_count = 0
        self._alert_count = 0

        # Ensure directory exists
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)

    # ──────────────────────────────────────────────────────────────
    # PUBLIC
    # ──────────────────────────────────────────────────────────────

    def write(self, event: dict) -> None:
        """
        Write a single event to the log file and optionally to stdout.
        Auto-rotates the file if it has grown too large.
        """
        self._rotate_if_needed()

        line = json.dumps(event, ensure_ascii=False)

        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

        self._event_count += 1
        if event.get("event_type", "").startswith("alert"):
            self._alert_count += 1

        if self.echo_console:
            self._print_event(event)

    def write_bulk(self, events: list[dict]) -> None:
        """Write multiple events at once (more efficient for seeding)."""
        self._rotate_if_needed()
        lines = [json.dumps(e, ensure_ascii=False) for e in events]
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        self._event_count += len(events)
        if self.echo_console:
            for event in events:
                self._print_event(event)

    def get_stats(self) -> dict:
        """Return writer statistics."""
        size_bytes = 0
        if os.path.exists(self.log_path):
            size_bytes = os.path.getsize(self.log_path)
        return {
            "events_written": self._event_count,
            "alerts_written": self._alert_count,
            "log_file":       self.log_path,
            "file_size_kb":   round(size_bytes / 1024, 2),
        }

    # ──────────────────────────────────────────────────────────────
    # PRIVATE
    # ──────────────────────────────────────────────────────────────

    def _rotate_if_needed(self) -> None:
        """Rotate log if it exceeds MAX_LOG_SIZE_MB."""
        if not os.path.exists(self.log_path):
            return
        size_mb = os.path.getsize(self.log_path) / (1024 * 1024)
        if size_mb < MAX_LOG_SIZE_MB:
            return

        # Shift existing rotated files: .4 → delete, .3 → .4, …
        for i in range(MAX_ROTATED_FILES - 1, 0, -1):
            src = f"{self.log_path}.{i}"
            dst = f"{self.log_path}.{i + 1}"
            if os.path.exists(src):
                shutil.move(src, dst)

        shutil.move(self.log_path, f"{self.log_path}.1")
        print(
            f"[LogWriter] Rotated log → "
            f"{self.log_path}.1  (was {size_mb:.1f} MB)"
        )

    def _print_event(self, event: dict) -> None:
        """Print a colour-coded one-liner to stdout."""
        severity  = event.get("severity", "INFO")
        etype     = event.get("event_type", "unknown").upper().replace("_", " ")
        src_ip    = event.get("src_ip", "-")
        username  = event.get("username", "-")
        status    = event.get("status", "-")
        timestamp = event.get("timestamp", "")[:19]

        colour = COLOURS.get(severity, "")
        reset  = COLOURS["RESET"]
        symbol = SYMBOLS.get(severity, "•")

        print(
            f"{colour}{symbol} [{timestamp}] "
            f"{severity:<8} | {etype:<26} | "
            f"user={username:<12} src={src_ip:<18} status={status}"
            f"{reset}"
        )
        sys.stdout.flush()