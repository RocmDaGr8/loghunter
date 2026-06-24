# LogHunter

A lightweight, **dependency-free** log threat hunter written in pure Python.

LogHunter parses Linux `auth.log` and web server (Apache/Nginx) access logs and
surfaces the things a SOC analyst cares about — brute-force attacks,
privilege-escalation attempts, login anomalies, and common web
recon/exploitation patterns — as a clean, severity-ranked report.

No `pip install`, no third-party packages. If you have Python 3.7+, it runs.

```
$ python -m loghunter samples/auth.log

LogHunter 1.0.0 — parsed 22/24 lines as 'auth' log

LogHunter — threat report
source: samples/auth.log
================================================================
  6 finding(s) — CRITICAL: 1  HIGH: 4  MEDIUM: 1
----------------------------------------------------------------

[1]  CRITICAL  successful-login-after-bruteforce
    Successful login for 'jsmith' from 198.51.100.23 after 4 failed
    attempts — possible account compromise.
    source IP: 198.51.100.23
...
```

## Why I built it

I'm studying toward SOC analyst / junior pentesting roles, and reading raw logs
by hand doesn't scale. LogHunter is my take on the core loop of a SIEM detection
rule: parse → normalize → apply detection logic → rank by severity → report.
It's intentionally small and readable so I can explain every detection in an
interview.

## Features

- **Two log sources:** Linux `auth.log` (SSH + sudo) and Apache/Nginx access logs
- **Auto-detection** of the log type, or force it with `--type`
- **Severity-ranked findings** (critical → info) with supporting evidence lines
- **JSON export** for piping into other tooling
- **Tunable thresholds** via CLI flags
- **Non-zero exit code** when a critical/high finding is present — drop it in a
  cron job or CI pipeline as a tripwire
- **Zero dependencies** + a unit test suite

## Detection rules

### Auth logs (`auth.log`)
| Rule | Severity | What it catches |
|------|----------|-----------------|
| `ssh-bruteforce` | high/critical | Many failed SSH logins from one IP |
| `successful-login-after-bruteforce` | critical | A login that succeeds after repeated failures (possible compromise) |
| `root-login-attempt` | high | Failed direct root SSH logins |
| `privilege-escalation` | high | `sudo` attempt by a user not in sudoers |
| `sudo-auth-failure` | medium | Failed sudo authentication |

### Web access logs
| Rule | Severity | What it catches |
|------|----------|-----------------|
| `endpoint-bruteforce` | high | High volume of 404s from one IP (directory enumeration) |
| `suspicious-request` | high | Path traversal, SQLi, XSS, sensitive files (URL-decoded) |
| `recon-tool-agent` | high | Known scanner User-Agents (sqlmap, nikto, nmap…), aggregated per IP |
| `web-scanning` | medium | High request volume from a single IP |

## Usage

```bash
# Auto-detect log type and scan
python -m loghunter /var/log/auth.log

# Force a type and export findings to JSON
python -m loghunter access.log --type access --json findings.json

# Tune thresholds
python -m loghunter auth.log --bruteforce-threshold 10
python -m loghunter access.log --notfound-threshold 25 --scan-threshold 50

# Plain output (no ANSI colors), e.g. when redirecting to a file
python -m loghunter auth.log --no-color > report.txt
```

### Options
| Flag | Default | Description |
|------|---------|-------------|
| `--type {auth,access,auto}` | `auto` | Log format |
| `--json PATH` | – | Write findings to a JSON file |
| `--bruteforce-threshold N` | 5 | Failed logins from one IP before flagging |
| `--scan-threshold N` | 20 | Requests from one IP before flagging scanning |
| `--notfound-threshold N` | 10 | 404s from one IP before flagging enumeration |
| `--no-color` | – | Disable colored output |

## Try it

The repo ships with sample logs that trigger every rule:

```bash
python -m loghunter samples/auth.log
python -m loghunter samples/access.log
```

## Running the tests

```bash
python -m unittest discover tests -v
```

## Project layout

```
loghunter/
├── loghunter/
│   ├── __main__.py     # CLI entry point
│   ├── parsers.py      # log line → normalized event
│   ├── detectors.py    # detection rules
│   └── report.py       # terminal + JSON output
├── samples/            # demo logs that trigger every rule
└── tests/              # unittest suite
```

## Roadmap

- Windows Event Log (EVTX) support
- GeoIP enrichment for source IPs
- Configurable detection rules via YAML
- Time-window correlation across log sources

## License

MIT — see [LICENSE](LICENSE).
