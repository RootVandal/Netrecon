# netrecon

A small TCP port scanner written in Python. It scans a host for open ports,
grabs service banners, and flags a handful of well-known, banner-detectable
issues (an FTP backdoor, exposed Telnet, outdated OpenSSH, etc).

I built this as a portfolio project to practice network programming and
learn how basic vulnerability scanners actually work under the hood, rather
than just running nmap and taking the output for granted.

## What it actually does (and doesn't)

- **Port scanning**: TCP connect scan (full handshake) using a thread pool.
  No raw sockets, no SYN scanning, no root privileges required — this is a
  deliberate tradeoff for portability over stealth/speed.
- **Banner grabbing**: reads whatever the service sends on connect, or sends
  a minimal probe for protocols that expect a request first (HTTP, Redis).
- **Vulnerability checks**: regex/string matching against banners for a
  short list of real CVEs and misconfigurations (see `netrecon/vulns.py`).
  This is **not** a CVE database lookup and it does not verify anything by
  exploiting it — it's the same category of technique as `nmap -sV` banner
  matching, with all the same limitations. A patched service that didn't
  change its version string will still get flagged; a modified banner will
  hide a real vulnerability. Treat findings as leads to check manually, not
  as proof.
- One active, opt-in check (`--check-anonymous-ftp`) actually attempts an
  FTP login rather than just reading a banner — it's gated behind a flag
  because it's the one thing this tool does that goes beyond passive
  reconnaissance.

This won't replace Nessus, OpenVAS, or `nmap --script vuln`. It's a learning
project that happens to produce genuinely useful output on a small set of
common issues.

## Why this exists

Most "vulnerability scanner" portfolio projects either wrap nmap or paste in
a huge, mostly-unverified CVE list. I wanted something small enough that I
could explain every line of it, so the checks here are limited to cases I
could actually test end-to-end (see the demo below, run against a fake
service, not a scraped screenshot).

## Install

```bash
git clone https://github.com/<your-username>/netrecon.git
cd netrecon
pip install -e .
```

Requires Python 3.10+. No runtime dependencies — only `socket`,
`concurrent.futures`, `argparse`, `json`, and `csv` from the standard
library. `pytest` is only needed to run the test suite.

## Usage

```bash
netrecon <target> [options]
```

| Option                  | Description                                             |
|--------------------------|----------------------------------------------------------|
| `-p`, `--ports`           | Ports to scan, e.g. `22,80,443` or `1-1024` (default `1-1024`) |
| `-t`, `--timeout`         | Per-port connection timeout in seconds (default `1.0`)   |
| `-w`, `--workers`         | Max concurrent threads (default `200`)                   |
| `--no-banners`            | Skip banner grabbing                                      |
| `--no-vuln-check`         | Grab banners but skip the heuristic checks                |
| `--check-anonymous-ftp`   | Actively attempt an anonymous FTP login on port 21 (opt-in) |
| `-o`, `--output FILE`     | Write results to a file                                   |
| `--format {json,csv}`     | Output file format (default `json`)                       |

### Example run

This is real output from scanning `127.0.0.1` against three local sockets
set up to mimic a vulnerable FTP server, an outdated SSH server, and an
Apache instance with a version-disclosing header:

```
$ netrecon 127.0.0.1 -p 2121,2222,8080,4444 -t 1
Only scan hosts you own or are explicitly authorized to test.
Port scanning systems without permission may be illegal where you live.
Scanning 127.0.0.1 (127.0.0.1) - 4 port(s)...
PORT    SERVICE       BANNER
----------------------------
2121    ?             220 (vsFTPd 2.3.4)
    [CRITICAL] vsftpd 2.3.4 backdoor (CVE-2011-2523)
        This version has a well-known backdoor triggered by a ':)' in the username, giving a root shell on port 6200. Upgrade immediately.
2222    ?             SSH-2.0-OpenSSH_6.6.1
    [MEDIUM] Outdated OpenSSH (6.6)
        Versions before 7.4 are affected by several known CVEs (user enumeration, auth bypass edge cases depending on config). Upgrade to a maintained release.
8080    http-alt      HTTP/1.1 200 OK
    [HIGH] Apache HTTP Server path traversal window (CVE-2021-41773 / CVE-2021-42013)
        Apache 2.4.41 falls in the version range affected by the 2021 path traversal / RCE issues if cgi/mod_proxy features are enabled. Upgrade to 2.4.51+.
    [INFO] HTTP Server header discloses version
        Server header is 'Apache/2.4.41 (Ubuntu)'. Version strings help an attacker fingerprint known vulnerabilities. Consider suppressing or genericizing it.
----------------------------
3 open port(s), 4 finding(s).
```

Port 4444 wasn't listening, so it's correctly left out of the results.

## How it's organized

```
netrecon/
├── scanner.py   # port parsing + threaded TCP connect scan
├── banners.py   # per-protocol banner grabbing
├── vulns.py     # banner pattern matching + active anonymous-FTP check
├── report.py    # console table, JSON/CSV export
└── cli.py       # argparse entry point, wires the above together
tests/           # pytest suite - real sockets on localhost, not mocks
```

Each module does one job so it's easy to read in isolation. `scanner.py`
doesn't know anything about vulnerabilities, `vulns.py` doesn't know
anything about sockets except in the one active check, and `cli.py` is
just glue.

## Running the tests

```bash
pip install pytest
pytest tests/ -v
```

The scanner tests spin up a real listening socket on localhost instead of
mocking `socket` internals, since a connect-scan is simple enough that
testing against the real thing is more honest than mocking it out.

## Legal note

Only scan systems you own or have explicit written permission to test.
Unauthorized port scanning is illegal in a lot of jurisdictions, full stop.
This tool prints a reminder of that every time it runs.

## Ideas for later

- UDP scanning (a lot more finicky than TCP - most UDP services don't
  respond to empty probes, so this needs protocol-specific probes)
- A small YAML/JSON file for the vuln rules instead of hardcoding them in
  `vulns.py`, so new checks don't require touching Python
- Service version detection closer to nmap's approach (multiple probes per
  port until something matches, rather than the fixed probe table here)
