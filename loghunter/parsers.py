"""Log line parsers.

Each parser turns a raw log line into a normalized dict, or returns None if the
line doesn't match the expected format. Keeping parsing separate from detection
means new log sources can be added without touching the detection rules.
"""

import re
from datetime import datetime

# ── Linux auth log (syslog format) ──────────────────────────────────────────
# Example:
#   Jun 24 08:15:01 web-01 sshd[2931]: Failed password for invalid user admin from 203.0.113.7 port 54122 ssh2
_AUTH_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>\w+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

# IPv4 address used across several message-level patterns
_IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"

AUTH_PATTERNS = {
    # SSH authentication
    "failed_password": re.compile(rf"Failed password for (?:invalid user )?(?P<user>\S+) from {_IP}"),
    "accepted_login": re.compile(rf"Accepted (?:password|publickey) for (?P<user>\S+) from {_IP}"),
    "invalid_user": re.compile(rf"Invalid user (?P<user>\S+) from {_IP}"),
    # sudo / privilege escalation. NOTE: the syslog regex already strips the
    # leading "sudo:" as the process name, so these match against the remaining
    # message. Order matters: match the dangerous, more specific patterns before
    # the generic "ran a command" one, since a "NOT in sudoers" line also
    # contains COMMAND=.
    "sudo_not_in_sudoers": re.compile(r"^(?P<user>\S+)\s+:.*user NOT in sudoers"),
    "sudo_auth_failure": re.compile(r"authentication failure.*\buser=(?P<user>\S+)"),
    "sudo_command": re.compile(r"^(?P<user>\S+)\s+:.*COMMAND=(?P<command>.*)$"),
}


def parse_auth_line(line):
    """Parse a single Linux auth.log line into a normalized event dict."""
    m = _AUTH_RE.match(line.rstrip("\n"))
    if not m:
        return None

    event = {
        "raw": line.rstrip("\n"),
        "host": m.group("host"),
        "process": m.group("process"),
        "timestamp": _parse_syslog_time(m.group("month"), m.group("day"), m.group("time")),
        "kind": None,
    }
    message = m.group("message")

    for kind, pattern in AUTH_PATTERNS.items():
        mm = pattern.search(message)
        if mm:
            event["kind"] = kind
            event.update(mm.groupdict())
            return event

    return None  # a line we don't have a rule for — ignore quietly


def _parse_syslog_time(month, day, time_str):
    """Syslog timestamps omit the year; assume the current year."""
    year = datetime.now().year
    try:
        return datetime.strptime(f"{month} {int(day):02d} {year} {time_str}", "%b %d %Y %H:%M:%S")
    except ValueError:
        return None


# ── Web access log (Common / Combined Log Format) ───────────────────────────
# Example:
#   203.0.113.7 - - [24/Jun/2026:08:15:01 +0000] "GET /admin HTTP/1.1" 404 512 "-" "sqlmap/1.5"
_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)


def parse_access_line(line):
    """Parse a single Apache/Nginx access log line into a normalized event dict."""
    m = _ACCESS_RE.match(line.rstrip("\n"))
    if not m:
        return None

    d = m.groupdict()
    return {
        "raw": line.rstrip("\n"),
        "ip": d["ip"],
        "timestamp": _parse_access_time(d["time"]),
        "method": d["method"],
        "path": d["path"],
        "status": int(d["status"]),
        "size": 0 if d["size"] == "-" else int(d["size"]),
        "referer": d.get("referer") or "",
        "agent": d.get("agent") or "",
    }


def _parse_access_time(time_str):
    try:
        # 24/Jun/2026:08:15:01 +0000
        return datetime.strptime(time_str.split()[0], "%d/%b/%Y:%H:%M:%S")
    except (ValueError, IndexError):
        return None
