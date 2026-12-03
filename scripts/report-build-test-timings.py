#!/usr/bin/env python3
"""Report Windows build-test phase durations without uploading input data."""

import argparse
import csv
from decimal import Decimal
import json
import math
from pathlib import Path
import re
import sys


ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
FINISHED = re.compile(r"Finished .+ target\(s\) in (.*)")
SECONDS = r"[0-9]+(?:\.[0-9]+)?"
CARGO_DURATION = re.compile(rf"(?:(?:([0-9]+)h )?([0-9]+)m )?({SECONDS})s")


def seconds(value):
    if re.fullmatch(SECONDS, value):
        number = float(value)
        if math.isfinite(number):
            return number
    return None


def cargo_finished(lines):
    duration = None
    for raw in lines:
        line = ANSI.sub("", raw).strip()
        finished = FINISHED.fullmatch(line)
        if not finished:
            continue
        match = CARGO_DURATION.fullmatch(finished[1])
        if duration is not None or not match:
            return None  # Reject malformed or ambiguous measurements.
        hours, minutes, elapsed = (float(part or 0) for part in match.groups())
        if (match[2] and elapsed >= 60) or (match[1] and minutes >= 60):
            return None
        duration = hours * 3600 + minutes * 60 + elapsed
        if not math.isfinite(duration):
            return None
    return duration


def binary_aggregate(lines):
    rows = csv.reader(lines, strict=True)
    header = next(rows, [])
    if header.count("duration_seconds") != 1:
        return None, None
    index = header.index("duration_seconds")
    total, count = Decimal(0), 0
    for count, row in enumerate(rows, 1):
        if len(row) != len(header) or not re.fullmatch(SECONDS, row[index]):
            return None, None
        total += Decimal(row[index])
    duration = float(total)
    return (duration, count) if count and math.isfinite(duration) else (None, None)


def read_optional(path, parse, missing):
    if path is not None:
        try:
            with path.open(encoding="utf-8", newline="") as source:
                return parse(source)
        except (OSError, UnicodeError, csv.Error):
            pass
    return missing


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("cargo-finished").add_argument("log", type=Path)
    report = commands.add_parser("report")
    report.add_argument("--build-wall", default="")
    report.add_argument("--cargo-finished", default="")
    report.add_argument("--test-command-wall", default="")
    report.add_argument("--test-csv", type=Path)
    report.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "cargo-finished":
        duration = read_optional(args.log, cargo_finished, None)
        if duration is not None:
            print(duration)
        return 0

    total, count = read_optional(args.test_csv, binary_aggregate, (None, None))
    phases = {
        "runner_setup_seconds": None,
        "build_cargo_finished_seconds": seconds(args.cargo_finished),
        "build_command_wall_seconds": seconds(args.build_wall.replace(",", ".")),
        "test_command_wall_seconds": seconds(args.test_command_wall.replace(",", ".")),
        "test_binary_sum_seconds": total,
        "test_binary_count": count,
        "runner_cleanup_seconds": None,
    }
    try:
        payload = json.dumps(phases, separators=(",", ":"), allow_nan=False)
        args.output.write_text(payload + "\n", encoding="utf-8")
    except OSError:
        print("Windows build-test phase report could not be written.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
