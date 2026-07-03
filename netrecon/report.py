"""Turning scan results into something readable: a console table, JSON, or CSV."""

from __future__ import annotations

import csv
import json
import sys
from dataclasses import asdict

from .scanner import PortResult

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def print_table(results: list[PortResult], file=None) -> None:
    """Print an aligned, dependency-free table of results + findings."""
    file = file or sys.stdout

    if not results:
        print("No open ports found.", file=file)
        return

    header = f"{'PORT':<8}{'SERVICE':<14}{'BANNER'}"
    print(header, file=file)
    print("-" * len(header), file=file)

    for r in results:
        banner = (r.banner or "").splitlines()[0][:70] if r.banner else "-"
        service = r.service or "?"
        print(f"{r.port:<8}{service:<14}{banner}", file=file)

        findings = getattr(r, "findings", None) or []
        for f in sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9)):
            ref = f" ({f.reference})" if f.reference else ""
            print(f"    [{f.severity.upper()}] {f.title}{ref}", file=file)
            print(f"        {f.detail}", file=file)

    total_findings = sum(len(getattr(r, "findings", None) or []) for r in results)
    print("-" * len(header), file=file)
    print(f"{len(results)} open port(s), {total_findings} finding(s).", file=file)


def _to_dicts(results: list[PortResult]) -> list[dict]:
    out = []
    for r in results:
        d = {"port": r.port, "service": r.service, "banner": r.banner}
        d["findings"] = [asdict(f) for f in (getattr(r, "findings", None) or [])]
        out.append(d)
    return out


def export_json(results: list[PortResult], path: str) -> None:
    with open(path, "w") as fh:
        json.dump(_to_dicts(results), fh, indent=2)


def export_csv(results: list[PortResult], path: str) -> None:
    rows = _to_dicts(results)
    with open(path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["port", "service", "banner", "severity", "title", "detail", "reference"])
        for row in rows:
            findings = row["findings"] or [{}]
            for f in findings:
                writer.writerow([
                    row["port"], row["service"], row["banner"],
                    f.get("severity", ""), f.get("title", ""),
                    f.get("detail", ""), f.get("reference", ""),
                ])
