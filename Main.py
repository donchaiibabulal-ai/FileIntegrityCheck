#!/usr/bin/env python3
"""File/directory integrity checker using SHA-256."""

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

APP_DIR = Path.home() / ".file_integrity_check"
BASELINE_FILE = APP_DIR / "baseline.json"
HISTORY_FILE = APP_DIR / "history.json"


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_json(path, default):
    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path, data):
    APP_DIR.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    with temp_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
    temp_path.replace(path)


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_paths(paths):
    """Return {absolute_file_path: sha256_hash}, skipping unreadable files."""
    results = {}

    for input_path in paths:
        path = Path(input_path).expanduser().resolve()

        if not path.exists():
            print(f"Warning: path not found: {path}", file=sys.stderr)
            continue

        files = [path] if path.is_file() else (
            item for item in path.rglob("*") if item.is_file()
        )

        for file_path in files:
            try:
                resolved = str(file_path.resolve())
                results[resolved] = sha256_file(file_path)
            except (OSError, PermissionError) as error:
                print(f"Warning: cannot read {file_path}: {error}", file=sys.stderr)

    return results


def record_history(record):
    history = load_json(HISTORY_FILE, [])
    history.append(record)
    save_json(HISTORY_FILE, history)


def notify(message):
    """Try a desktop notification; fall back to printing."""
    try:
        from plyer import notification
        notification.notify(
            title="File Integrity Check",
            message=message,
            timeout=10,
        )
    except Exception:
        print(f"\nNOTIFICATION: {message}")


def print_results(results):
    if not results:
        print("No files found to check.")
        return

    for status in ("MODIFIED", "NEW", "MISSING", "UNCHANGED"):
        files = results.get(status, [])
        for file_path in files:
            print(f"{status:9} {file_path}")

    counts = {status: len(results.get(status, [])) for status in results}
    print(
        "\nSummary: "
        + ", ".join(f"{status.lower()}={count}" for status, count in counts.items())
    )


def export_report(record, output_path):
    output = Path(output_path).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)

    if output.suffix.lower() == ".csv":
        with output.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["timestamp", "status", "file"])
            for status, files in record["results"].items():
                for file_path in files:
                    writer.writerow([record["timestamp"], status, file_path])
    else:
        with output.open("w", encoding="utf-8") as file:
            json.dump(record, file, indent=2)

    print(f"Report saved to {output}")


def create_baseline(paths):
    files = scan_paths(paths)
    baseline = {
        "created_at": timestamp(),
        "algorithm": "SHA-256",
        "files": files,
    }
    save_json(BASELINE_FILE, baseline)
    print(f"Baseline saved: {len(files)} files")
    print(f"Location: {BASELINE_FILE}")


def check_integrity(paths=None, report_path=None, send_alert=True):
    baseline = load_json(BASELINE_FILE, None)
    if not baseline:
        print("No baseline found. Create one first with the 'baseline' command.")
        return None

    scan_targets = paths or list(baseline["files"].keys())
    current = scan_paths(scan_targets)
    old = baseline["files"]

    results = {
        "MODIFIED": sorted(
            path for path in current.keys() & old.keys()
            if current[path] != old[path]
        ),
        "NEW": sorted(current.keys() - old.keys()),
        "MISSING": sorted(old.keys() - current.keys()),
        "UNCHANGED": sorted(
            path for path in current.keys() & old.keys()
            if current[path] == old[path]
        ),
    }

    record = {
        "timestamp": timestamp(),
        "algorithm": "SHA-256",
        "results": results,
    }

    record_history(record)
    print_results(results)

    changed_count = sum(len(results[key]) for key in ("MODIFIED", "NEW", "MISSING"))
    if changed_count and send_alert:
        notify(f"{changed_count} file integrity change(s) detected.")

    if report_path:
        export_report(record, report_path)

    return record


def show_history():
    history = load_json(HISTORY_FILE, [])
    if not history:
        print("No scan history yet.")
        return

    for record in history:
        counts = {
            status.lower(): len(files)
            for status, files in record["results"].items()
        }
        print(f"{record['timestamp']} — {counts}")


def run_schedule(paths, interval, report_path=None):
    print(f"Scheduled scans every {interval} seconds. Press Ctrl+C to stop.")
    try:
        while True:
            print(f"\nScan started: {timestamp()}")
            check_integrity(paths, report_path)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nScheduler stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="Create and verify SHA-256 file integrity baselines."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    baseline_parser = commands.add_parser("baseline", help="Create or replace a baseline.")
    baseline_parser.add_argument("paths", nargs="+", help="Files or folders to monitor.")

    check_parser = commands.add_parser("check", help="Check files against the baseline.")
    check_parser.add_argument("paths", nargs="*", help="Optional files or folders to check.")
    check_parser.add_argument("--report", help="Export results to .csv or .json.")

    schedule_parser = commands.add_parser("schedule", help="Run checks repeatedly.")
    schedule_parser.add_argument("--interval", type=int, default=3600,
                                 help="Seconds between scans (default: 3600).")
    schedule_parser.add_argument("paths", nargs="*",
                                 help="Optional files or folders to check.")
    schedule_parser.add_argument("--report", help="Export each scan to .csv or .json.")

    commands.add_parser("history", help="Show previous scan summaries.")

    args = parser.parse_args()

    if args.command == "baseline":
        create_baseline(args.paths)
    elif args.command == "check":
        check_integrity(args.paths or None, args.report)
    elif args.command == "schedule":
        if args.interval < 1:
            parser.error("--interval must be at least 1 second.")
        run_schedule(args.paths or None, args.interval, args.report)
    elif args.command == "history":
        show_history()


if __name__ == "__main__":
    main()
