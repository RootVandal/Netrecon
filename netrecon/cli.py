"""Command-line entry point."""

from __future__ import annotations

import argparse
import socket
import sys

from . import __version__
from .banners import grab_banner
from .report import export_csv, export_json, print_table
from .scanner import parse_port_spec, resolve_host, scan_ports
from .vulns import check_anonymous_ftp, check_banner

DEFAULT_PORTS = "1-1024"

DISCLAIMER = (
    "Only scan hosts you own or are explicitly authorized to test.\n"
    "Port scanning systems without permission may be illegal where you live."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netrecon",
        description="Threaded TCP port scanner with banner-based vulnerability heuristics.",
    )
    parser.add_argument("target", help="hostname or IP to scan")
    parser.add_argument(
        "-p", "--ports", default=DEFAULT_PORTS,
        help=f"ports to scan, e.g. '22,80,443' or '1-1024' (default: {DEFAULT_PORTS})",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=1.0,
        help="per-port connection timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "-w", "--workers", type=int, default=200,
        help="max concurrent worker threads (default: 200)",
    )
    parser.add_argument(
        "--no-banners", action="store_true",
        help="skip banner grabbing (faster, but no vuln checks either)",
    )
    parser.add_argument(
        "--no-vuln-check", action="store_true",
        help="grab banners but skip the vulnerability heuristics",
    )
    parser.add_argument(
        "--check-anonymous-ftp", action="store_true",
        help="actively attempt an anonymous FTP login if port 21 is open "
             "(this performs a real login, not just a banner read)",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="write results to FILE instead of (in addition to) the console",
    )
    parser.add_argument(
        "--format", choices=["json", "csv"], default="json",
        help="format for --output (default: json)",
    )
    parser.add_argument("--version", action="version", version=f"netrecon {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    print(DISCLAIMER, file=sys.stderr)

    try:
        ip = resolve_host(args.target)
    except socket.gaierror as e:
        print(f"Could not resolve '{args.target}': {e}", file=sys.stderr)
        return 1

    try:
        ports = parse_port_spec(args.ports)
    except ValueError as e:
        print(f"Invalid --ports value: {e}", file=sys.stderr)
        return 1

    print(f"Scanning {args.target} ({ip}) - {len(ports)} port(s)...", file=sys.stderr)

    results = scan_ports(ip, ports, timeout=args.timeout, max_workers=args.workers)

    if not args.no_banners:
        for r in results:
            banner = grab_banner(ip, r.port, timeout=max(args.timeout, 2.0))
            r.banner = banner
            if not args.no_vuln_check:
                r.findings = check_banner(r.port, banner)

    if args.check_anonymous_ftp and any(r.port == 21 for r in results):
        finding = check_anonymous_ftp(ip)
        if finding:
            for r in results:
                if r.port == 21:
                    r.findings.append(finding)

    print_table(results)

    if args.output:
        if args.format == "json":
            export_json(results, args.output)
        else:
            export_csv(results, args.output)
        print(f"\nResults written to {args.output}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
