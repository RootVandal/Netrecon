"""Core TCP port scanning logic.

Uses plain sockets (no raw/SYN scanning, no root required) with a thread
pool to check many ports concurrently. This is a "connect scan" - it
completes the full TCP handshake, which is slower than a SYN scan but
works from userland on any OS.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Iterable


@dataclass
class PortResult:
    port: int
    open: bool
    service: str | None = None
    banner: str | None = None
    findings: list = field(default_factory=list)


# A short list of well-known ports so we can label results even when we
# can't grab a banner. Not exhaustive - just the ones this tool actually
# has vuln checks for, plus a handful of common ones.
COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
}


def parse_port_spec(spec: str) -> list[int]:
    """Turn '22,80,1000-1010' into a sorted list of unique ports."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            start, end = int(start), int(end)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))

    bad = [p for p in ports if p < 1 or p > 65535]
    if bad:
        raise ValueError(f"port(s) out of range 1-65535: {sorted(bad)}")

    return sorted(ports)


def resolve_host(target: str) -> str:
    """Resolve a hostname to an IP. Raises socket.gaierror if it can't."""
    return socket.gethostbyname(target)


def _check_port(host: str, port: int, timeout: float) -> bool:
    """Return True if a TCP connection to host:port succeeds."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        return result == 0


def scan_ports(
    host: str,
    ports: Iterable[int],
    timeout: float = 1.0,
    max_workers: int = 200,
) -> list[PortResult]:
    """Check a list of ports on `host`, returning only the ones that are open.

    Runs checks concurrently with a thread pool since each check just
    blocks waiting on the network - threads are fine here, we don't need
    processes.
    """
    ports = list(ports)
    open_ports: list[PortResult] = []

    with ThreadPoolExecutor(max_workers=min(max_workers, len(ports) or 1)) as pool:
        futures = {
            pool.submit(_check_port, host, port, timeout): port for port in ports
        }
        for future in as_completed(futures):
            port = futures[future]
            try:
                is_open = future.result()
            except Exception:
                is_open = False
            if is_open:
                open_ports.append(
                    PortResult(port=port, open=True, service=COMMON_PORTS.get(port))
                )

    open_ports.sort(key=lambda r: r.port)
    return open_ports
