"""Detection rules.

Each detector consumes the list of parsed events and yields Finding dicts.
A Finding has: severity, rule, source_ip (optional), description, and evidence
(a small list of supporting raw log lines or counts).
"""

import re
from collections import defaultdict
from urllib.parse import unquote

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def finding(severity, rule, description, source_ip=None, evidence=None):
    return {
        "severity": severity,
        "rule": rule,
        "source_ip": source_ip,
        "description": description,
        "evidence": evidence or [],
    }


# ── Auth log detectors ──────────────────────────────────────────────────────

def detect_ssh_bruteforce(events, threshold=5):
    """Flag IPs with many failed SSH passwords — classic brute-force signature."""
    fails = defaultdict(list)
    for e in events:
        if e.get("kind") in ("failed_password", "invalid_user"):
            fails[e["ip"]].append(e)

    findings = []
    for ip, evs in fails.items():
        if len(evs) >= threshold:
            users = sorted({e.get("user", "?") for e in evs})
            sev = "critical" if len(evs) >= threshold * 4 else "high"
            findings.append(finding(
                sev, "ssh-bruteforce",
                f"{len(evs)} failed SSH logins from {ip} targeting {len(users)} user(s): "
                f"{', '.join(users[:6])}{'...' if len(users) > 6 else ''}",
                source_ip=ip,
                evidence=[e["raw"] for e in evs[:3]],
            ))
    return findings


def detect_successful_after_bruteforce(events, min_fails=3):
    """An IP that failed repeatedly then succeeded is a possible compromise."""
    fails = defaultdict(int)
    findings = []
    for e in events:
        if e.get("kind") in ("failed_password", "invalid_user"):
            fails[e["ip"]] += 1
        elif e.get("kind") == "accepted_login":
            if fails.get(e["ip"], 0) >= min_fails:
                findings.append(finding(
                    "critical", "successful-login-after-bruteforce",
                    f"Successful login for '{e.get('user')}' from {e['ip']} after "
                    f"{fails[e['ip']]} failed attempts — possible account compromise.",
                    source_ip=e["ip"],
                    evidence=[e["raw"]],
                ))
    return findings


def detect_root_login_attempts(events, threshold=1):
    """Direct root SSH attempts — root login should normally be disabled."""
    root_fails = [e for e in events
                  if e.get("kind") == "failed_password" and e.get("user") == "root"]
    if len(root_fails) >= threshold:
        by_ip = sorted({e["ip"] for e in root_fails})
        return [finding(
            "high", "root-login-attempt",
            f"{len(root_fails)} failed root SSH login attempt(s) from {len(by_ip)} IP(s): "
            f"{', '.join(by_ip[:6])}.",
            evidence=[e["raw"] for e in root_fails[:3]],
        )]
    return []


def detect_privilege_escalation(events):
    """Failed sudo / not-in-sudoers events indicate priv-esc attempts."""
    findings = []
    for e in events:
        if e.get("kind") == "sudo_not_in_sudoers":
            findings.append(finding(
                "high", "privilege-escalation",
                f"User '{e.get('user')}' attempted sudo but is NOT in sudoers on {e['host']}.",
                evidence=[e["raw"]],
            ))
        elif e.get("kind") == "sudo_auth_failure":
            findings.append(finding(
                "medium", "sudo-auth-failure",
                f"Failed sudo authentication for user '{e.get('user')}' on {e['host']}.",
                evidence=[e["raw"]],
            ))
    return findings


# ── Web access log detectors ────────────────────────────────────────────────

_SUSPICIOUS_PATH = re.compile(
    r"(\.\./)|(/etc/passwd)|(\.env)|(/\.git)|(union\s+select)|(<script)|"
    r"(/wp-admin)|(/phpmyadmin)|(cmd=)|(\beval\()|(base64_decode)|(/\.aws)",
    re.IGNORECASE,
)
_RECON_AGENTS = re.compile(
    r"(sqlmap)|(nikto)|(nmap)|(masscan)|(dirbuster)|(gobuster)|(wpscan)|"
    r"(hydra)|(nessus)|(acunetix)|(fuzz)",
    re.IGNORECASE,
)


def detect_web_scanning(events, threshold=20):
    """High request volume from a single IP suggests automated scanning."""
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["ip"]].append(e)

    findings = []
    for ip, evs in by_ip.items():
        if len(evs) >= threshold:
            findings.append(finding(
                "medium", "web-scanning",
                f"{len(evs)} requests from {ip} — high volume consistent with automated scanning.",
                source_ip=ip,
                evidence=[evs[0]["raw"]],
            ))
    return findings


def detect_high_404_rate(events, threshold=10):
    """Many 404s from one IP looks like directory/endpoint brute-forcing."""
    by_ip = defaultdict(lambda: {"total": 0, "notfound": 0, "samples": []})
    for e in events:
        rec = by_ip[e["ip"]]
        rec["total"] += 1
        if e["status"] == 404:
            rec["notfound"] += 1
            if len(rec["samples"]) < 3:
                rec["samples"].append(e["raw"])

    findings = []
    for ip, rec in by_ip.items():
        if rec["notfound"] >= threshold:
            findings.append(finding(
                "high", "endpoint-bruteforce",
                f"{rec['notfound']} HTTP 404s from {ip} (of {rec['total']} requests) — "
                f"likely directory/endpoint enumeration.",
                source_ip=ip,
                evidence=rec["samples"],
            ))
    return findings


def detect_suspicious_requests(events):
    """Path-traversal, SQLi, XSS, and sensitive-file hits.

    Each suspicious request is reported individually (these are high-signal and
    you want the exact line), but the URL is decoded first so encoded payloads
    like ``UNION%20SELECT`` and ``%3Cscript%3E`` are not missed.
    """
    findings = []
    for e in events:
        decoded = unquote(e["path"])
        if _SUSPICIOUS_PATH.search(decoded):
            findings.append(finding(
                "high", "suspicious-request",
                f"Suspicious request from {e['ip']}: {e['method']} {decoded} "
                f"(HTTP {e['status']}).",
                source_ip=e["ip"],
                evidence=[e["raw"]],
            ))
    return findings


def detect_recon_tool_agents(events):
    """Known scanner/exploitation tools in the User-Agent, aggregated per IP.

    Reported once per IP with a request count, rather than once per request, so
    a single sqlmap run doesn't bury the report under dozens of duplicates.
    """
    by_ip = defaultdict(lambda: {"count": 0, "agents": set(), "sample": None})
    for e in events:
        if e["agent"] and _RECON_AGENTS.search(e["agent"]):
            rec = by_ip[e["ip"]]
            rec["count"] += 1
            rec["agents"].add(e["agent"])
            if rec["sample"] is None:
                rec["sample"] = e["raw"]

    findings = []
    for ip, rec in by_ip.items():
        agents = ", ".join(sorted(rec["agents"]))
        findings.append(finding(
            "high", "recon-tool-agent",
            f"{rec['count']} request(s) from {ip} using known recon/exploitation "
            f"tool User-Agent(s): {agents}.",
            source_ip=ip,
            evidence=[rec["sample"]],
        ))
    return findings


# ── Orchestration ───────────────────────────────────────────────────────────

AUTH_DETECTORS = [
    detect_ssh_bruteforce,
    detect_successful_after_bruteforce,
    detect_root_login_attempts,
    detect_privilege_escalation,
]
ACCESS_DETECTORS = [
    detect_web_scanning,
    detect_high_404_rate,
    detect_suspicious_requests,
    detect_recon_tool_agents,
]


def run_detectors(events, detectors):
    findings = []
    for det in detectors:
        findings.extend(det(events))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return findings
