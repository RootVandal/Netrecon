"""Banner grabbing.

Some services announce themselves as soon as you connect (FTP, SSH,
SMTP, Telnet). Others wait for a request (HTTP). We handle both cases
with a small per-port probe table.
"""

from __future__ import annotations

import socket

# Ports where the server sends data first - just read, no need to send anything.
_PASSIVE_PORTS = {21, 22, 23, 25, 110, 143}

# Ports where we need to send a request before anything comes back.
_PROBES = {
    80: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n",
    6379: b"INFO\r\n",
}


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str | None:
    """Try to read a service banner from host:port. Returns None on failure."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))

            if port in _PROBES:
                sock.sendall(_PROBES[port])
            elif port not in _PASSIVE_PORTS:
                # Unknown service: try sending a bare newline, some things
                # reply to that, most just ignore it and we fall through
                # to the recv with whatever they sent on connect (if anything).
                try:
                    sock.sendall(b"\r\n")
                except OSError:
                    pass

            data = sock.recv(1024)
            if not data:
                return None
            return data.decode(errors="replace").strip()
    except (OSError, socket.timeout):
        return None
