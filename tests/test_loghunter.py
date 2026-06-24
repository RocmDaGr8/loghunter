"""Unit tests for LogHunter. Run with: python -m unittest discover tests"""

import unittest

from loghunter.parsers import parse_auth_line, parse_access_line
from loghunter import detectors as d


class TestAuthParser(unittest.TestCase):
    def test_failed_password(self):
        line = "Jun 24 08:14:55 web-01 sshd[2901]: Failed password for invalid user admin from 203.0.113.7 port 54110 ssh2"
        e = parse_auth_line(line)
        self.assertEqual(e["kind"], "failed_password")
        self.assertEqual(e["ip"], "203.0.113.7")
        self.assertEqual(e["user"], "admin")

    def test_accepted_login(self):
        line = "Jun 24 08:16:20 web-01 sshd[2954]: Accepted password for jsmith from 198.51.100.23 port 41009 ssh2"
        e = parse_auth_line(line)
        self.assertEqual(e["kind"], "accepted_login")
        self.assertEqual(e["user"], "jsmith")

    def test_not_in_sudoers_beats_command(self):
        # This line also contains COMMAND= but must classify as the dangerous rule.
        line = "Jun 24 08:19:05 web-01 sudo:  badguy : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash"
        e = parse_auth_line(line)
        self.assertEqual(e["kind"], "sudo_not_in_sudoers")
        self.assertEqual(e["user"], "badguy")

    def test_garbage_returns_none(self):
        self.assertIsNone(parse_auth_line("not a real log line"))


class TestAccessParser(unittest.TestCase):
    def test_combined_format(self):
        line = '198.51.100.77 - - [24/Jun/2026:08:11:00 +0000] "GET /admin HTTP/1.1" 404 512 "-" "sqlmap/1.5"'
        e = parse_access_line(line)
        self.assertEqual(e["ip"], "198.51.100.77")
        self.assertEqual(e["status"], 404)
        self.assertEqual(e["path"], "/admin")
        self.assertEqual(e["agent"], "sqlmap/1.5")


class TestDetectors(unittest.TestCase):
    def _auth(self, lines):
        return [e for e in (parse_auth_line(l) for l in lines) if e]

    def test_bruteforce_threshold(self):
        lines = [f"Jun 24 08:14:{i:02d} web-01 sshd[1]: Failed password for root from 5.5.5.5 port 1 ssh2"
                 for i in range(6)]
        findings = d.detect_ssh_bruteforce(self._auth(lines), threshold=5)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_ip"], "5.5.5.5")

    def test_below_threshold_no_finding(self):
        lines = [f"Jun 24 08:14:{i:02d} web-01 sshd[1]: Failed password for root from 5.5.5.5 port 1 ssh2"
                 for i in range(3)]
        self.assertEqual(d.detect_ssh_bruteforce(self._auth(lines), threshold=5), [])

    def test_successful_after_bruteforce(self):
        lines = [
            "Jun 24 08:16:02 web-01 sshd[1]: Failed password for jsmith from 1.2.3.4 port 1 ssh2",
            "Jun 24 08:16:05 web-01 sshd[1]: Failed password for jsmith from 1.2.3.4 port 1 ssh2",
            "Jun 24 08:16:08 web-01 sshd[1]: Failed password for jsmith from 1.2.3.4 port 1 ssh2",
            "Jun 24 08:16:20 web-01 sshd[1]: Accepted password for jsmith from 1.2.3.4 port 1 ssh2",
        ]
        findings = d.detect_successful_after_bruteforce(self._auth(lines), min_fails=3)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_encoded_sqli_detected(self):
        line = '1.1.1.1 - - [24/Jun/2026:08:12:05 +0000] "GET /s?q=1%27%20UNION%20SELECT%201 HTTP/1.1" 500 1 "-" "x"'
        e = parse_access_line(line)
        findings = d.detect_suspicious_requests([e])
        self.assertEqual(len(findings), 1)

    def test_recon_agent_aggregated(self):
        lines = [f'9.9.9.9 - - [24/Jun/2026:08:11:0{i} +0000] "GET /a HTTP/1.1" 404 1 "-" "sqlmap/1.5"'
                 for i in range(5)]
        events = [parse_access_line(l) for l in lines]
        findings = d.detect_recon_tool_agents(events)
        self.assertEqual(len(findings), 1)  # one per IP, not one per request
        self.assertIn("5 request", findings[0]["description"])


if __name__ == "__main__":
    unittest.main()
