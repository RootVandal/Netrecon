"""Banner-based vulnerability heuristics.

Important scope note: this does NOT do active exploitation or CVE
verification against a live database. It matches banner strings and open
ports against a short list of known-bad patterns (real CVEs, but matched
by version string, so it will have false positives/negatives like any
banner-based check - a patched build that didn't change its version
string will still get flagged). Good enough for a lab/portfolio scanner,
not a replacement for Nessus/OpenVAS/nmap --script vuln.
"""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass


@dataclass
class Finding:
    port: int
    severity: str  # "info" | "low" | "medium" | "high" | "critical"
    title: str
    detail: str
    reference: str | None = None


def _finding(port, severity, title, detail, reference=None):
    return Finding(port=port, severity=severity, title=title, detail=detail, reference=reference)


def check_banner(port: int, banner: str | None) -> list[Finding]:
    """Run all banner-pattern checks for a single open port."""
    findings: list[Finding] = []
    if banner is None:
        return findings

    b = banner

    # --- vsftpd 2.3.4 backdoor (CVE-2011-2523) ---
    if re.search(r"vsftpd 2\.3\.4", b, re.IGNORECASE):
        findings.append(_finding(
            port, "critical",
            "vsftpd 2.3.4 backdoor",
            "This version has a well-known backdoor triggered by a ':)' in the "
            "username, giving a root shell on port 6200. Upgrade immediately.",
            "CVE-2011-2523",
        ))

    # --- ProFTPD 1.3.3c backdoor (CVE-2010-4221) ---
    if re.search(r"ProFTPD 1\.3\.3c", b, re.IGNORECASE):
        findings.append(_finding(
            port, "critical",
            "ProFTPD 1.3.3c backdoor",
            "This build was distributed with an injected backdoor in the source. "
            "Treat any host running it as compromised until proven otherwise.",
            "CVE-2010-4221",
        ))

    # --- Telnet: insecure by design, not a specific CVE ---
    if port == 23:
        findings.append(_finding(
            port, "high",
            "Telnet exposed",
            "Telnet sends credentials and traffic in cleartext. Any network "
            "position between client and server can read logins. Replace with SSH.",
        ))

    # --- FTP: cleartext credentials ---
    if port == 21:
        findings.append(_finding(
            port, "low",
            "FTP sends credentials in cleartext",
            "Plain FTP has no transport encryption. If this needs to be public, "
            "use FTPS or SFTP instead.",
        ))

    # --- OpenSSH version check (rough - flags old major.minor) ---
    m = re.search(r"OpenSSH[_ ]([0-9]+)\.([0-9]+)", b)
    if m:
        major, minor = int(m.group(1)), int(m.group(2))
        if (major, minor) < (7, 4):
            findings.append(_finding(
                port, "medium",
                f"Outdated OpenSSH ({major}.{minor})",
                "Versions before 7.4 are affected by several known CVEs "
                "(user enumeration, auth bypass edge cases depending on config). "
                "Upgrade to a maintained release.",
            ))

    # --- HTTP: Server header version disclosure ---
    server_match = re.search(r"Server:\s*(.+)", b, re.IGNORECASE)
    if server_match:
        server_value = server_match.group(1).strip()
        if re.search(r"/\d", server_value):
            findings.append(_finding(
                port, "info",
                "HTTP Server header discloses version",
                f"Server header is '{server_value}'. Version strings help an "
                "attacker fingerprint known vulnerabilities. Consider suppressing "
                "or genericizing it.",
            ))

        # Apache path traversal / RCE window (CVE-2021-41773 / -42013)
        apache_match = re.search(r"Apache/(\d+)\.(\d+)\.(\d+)", server_value)
        if apache_match:
            version = tuple(int(x) for x in apache_match.groups())
            if version < (2, 4, 51):
                findings.append(_finding(
                    port, "high",
                    "Apache HTTP Server path traversal window",
                    f"Apache {'.'.join(map(str, version))} falls in the version "
                    "range affected by the 2021 path traversal / RCE issues if "
                    "cgi/mod_proxy features are enabled. Upgrade to 2.4.51+.",
                    "CVE-2021-41773 / CVE-2021-42013",
                ))

    # --- Redis without auth ---
    if port == 6379 and ("redis_version" in b.lower() or b.startswith("$") or b.startswith("+")):
        findings.append(_finding(
            port, "high",
            "Redis reachable without authentication",
            "The INFO command succeeded without a password. An exposed Redis "
            "instance can be used to read/write data or, in some setups, achieve "
            "remote code execution via module loading. Bind to localhost or set "
            "requirepass.",
        ))

    return findings


def check_anonymous_ftp(host: str, port: int = 21, timeout: float = 3.0) -> Finding | None:
    """Actively try an anonymous FTP login. Opt-in check (it does log in).

    Only call this against systems you're authorized to test - unlike the
    passive banner checks, this performs a real login attempt.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.recv(512)  # welcome banner

            sock.sendall(b"USER anonymous\r\n")
            user_resp = sock.recv(512).decode(errors="replace")
            if not user_resp.startswith("331"):  # 331 = need password, proceed
                return None

            sock.sendall(b"PASS anon@example.com\r\n")
            pass_resp = sock.recv(512).decode(errors="replace")

            if "230" in pass_resp:  # 230 = login successful
                return Finding(
                    port=port,
                    severity="high",
                    title="Anonymous FTP login allowed",
                    detail=(
                        "The server accepted an anonymous login "
                        f"(response: {pass_resp.strip()!r}). Anyone can log in "
                        "and browse/download files unless permissions are locked down."
                    ),
                )
            return None
    except (OSError, socket.timeout):
        return None
