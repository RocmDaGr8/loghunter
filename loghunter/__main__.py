"""LogHunter CLI.

Usage:
    python -m loghunter <logfile> [--type auth|access|auto] [--json out.json]
                        [--bruteforce-threshold N] [--404-threshold N]
                        [--scan-threshold N] [--no-color]
"""

import argparse
import sys

from . import __version__
from .parsers import parse_auth_line, parse_access_line
from .detectors import run_detectors, AUTH_DETECTORS, ACCESS_DETECTORS
from .report import print_report, export_json


def detect_log_type(path, sample_lines=50):
    """Guess whether a file is an auth log or a web access log."""
    auth_hits = access_hits = 0
    try:
        with open(path, "r", errors="replace") as fh:
            for _, line in zip(range(sample_lines), fh):
                if parse_access_line(line):
                    access_hits += 1
                elif parse_auth_line(line):
                    auth_hits += 1
    except OSError as e:
        sys.exit(f"error: cannot read {path}: {e}")
    return "access" if access_hits >= auth_hits else "auth"


def parse_file(path, log_type):
    parser = parse_auth_line if log_type == "auth" else parse_access_line
    events, parsed, total = [], 0, 0
    try:
        with open(path, "r", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                total += 1
                ev = parser(line)
                if ev:
                    events.append(ev)
                    parsed += 1
    except OSError as e:
        sys.exit(f"error: cannot read {path}: {e}")
    return events, parsed, total


def build_arg_parser():
    p = argparse.ArgumentParser(
        prog="loghunter",
        description="Hunt for threats in Linux auth logs and web access logs.",
    )
    p.add_argument("logfile", help="path to the log file to analyze")
    p.add_argument("--type", choices=["auth", "access", "auto"], default="auto",
                   help="log type (default: auto-detect)")
    p.add_argument("--json", metavar="PATH", help="export findings to a JSON file")
    p.add_argument("--bruteforce-threshold", type=int, default=5,
                   help="failed logins from one IP before flagging (default: 5)")
    p.add_argument("--scan-threshold", type=int, default=20,
                   help="requests from one IP before flagging scanning (default: 20)")
    p.add_argument("--notfound-threshold", type=int, default=10,
                   help="404s from one IP before flagging enumeration (default: 10)")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--version", action="version", version=f"LogHunter {__version__}")
    return p


def main(argv=None):
    args = build_arg_parser().parse_args(argv)

    log_type = args.type if args.type != "auto" else detect_log_type(args.logfile)
    events, parsed, total = parse_file(args.logfile, log_type)

    print(f"\nLogHunter {__version__} — parsed {parsed}/{total} lines as '{log_type}' log")

    if log_type == "auth":
        # apply tunable thresholds via closures
        from . import detectors as d
        detectors = [
            lambda e: d.detect_ssh_bruteforce(e, args.bruteforce_threshold),
            d.detect_successful_after_bruteforce,
            d.detect_root_login_attempts,
            d.detect_privilege_escalation,
        ]
    else:
        from . import detectors as d
        detectors = [
            lambda e: d.detect_web_scanning(e, args.scan_threshold),
            lambda e: d.detect_high_404_rate(e, args.notfound_threshold),
            d.detect_suspicious_requests,
            d.detect_recon_tool_agents,
        ]

    findings = run_detectors(events, detectors)
    print_report(findings, args.logfile, color=False if args.no_color else None)

    if args.json:
        export_json(findings, args.logfile, args.json)

    # exit non-zero when something serious is found — handy for CI / cron alerts
    if any(f["severity"] in ("critical", "high") for f in findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
