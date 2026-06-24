"""Output formatting: colored terminal report and JSON export."""

import json
import sys
from collections import Counter

_COLORS = {
    "critical": "\033[97;41m",  # white on red
    "high": "\033[91m",         # red
    "medium": "\033[93m",       # yellow
    "low": "\033[96m",          # cyan
    "info": "\033[90m",         # grey
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GREEN = "\033[92m"


def _supports_color():
    return sys.stdout.isatty()


def _c(text, color, enabled):
    return f"{color}{text}{_RESET}" if enabled else text


def print_report(findings, source_label, color=None):
    """Print a human-readable terminal report."""
    enabled = _supports_color() if color is None else color

    print()
    print(_c(f"{_BOLD}LogHunter — threat report{_RESET}", _BOLD, enabled))
    print(_c(f"source: {source_label}", _DIM, enabled))
    print("=" * 64)

    if not findings:
        print(_c("  No threats detected. ✔", _GREEN, enabled))
        print()
        return

    counts = Counter(f["severity"] for f in findings)
    summary = "  ".join(
        _c(f"{sev.upper()}: {counts[sev]}", _COLORS[sev], enabled)
        for sev in ("critical", "high", "medium", "low", "info") if counts.get(sev)
    )
    print(f"  {len(findings)} finding(s) — {summary}")
    print("-" * 64)

    for i, f in enumerate(findings, 1):
        tag = _c(f" {f['severity'].upper()} ", _COLORS[f["severity"]], enabled)
        print(f"\n[{i}] {tag} {_c(f['rule'], _BOLD, enabled)}")
        print(f"    {f['description']}")
        if f.get("source_ip"):
            print(_c(f"    source IP: {f['source_ip']}", _DIM, enabled))
        for line in f.get("evidence", []):
            print(_c(f"      | {line}", _DIM, enabled))
    print()


def export_json(findings, source_label, path):
    payload = {
        "source": source_label,
        "total_findings": len(findings),
        "severity_counts": dict(Counter(f["severity"] for f in findings)),
        "findings": findings,
    }
    with open(path, "w") as fh:
        json.dump(payload, fh, indent=2)
    print(f"  → wrote {len(findings)} finding(s) to {path}")
