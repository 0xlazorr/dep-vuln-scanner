"""CLI for Dependency Vulnerability Scanner."""

import argparse
import sys
from pathlib import Path

from osv_client import OSVClient
from parsers import parse_package_lock, parse_requirements
from report import format_findings

SEV_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def main(argv: list[str] | None = None, client: OSVClient | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dependency Vulnerability Scanner")
    parser.add_argument("lockfile", help="Path to requirements.txt or package-lock.json")
    parser.add_argument(
        "--fail-on",
        default="high",
        type=lambda s: s.upper(),
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
    )
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--cache", default=".osv_cache.json", help="Cache file path")
    args = parser.parse_args(argv)

    p = Path(args.lockfile)
    if not p.exists():
        print(f"Error: File not found: {p}", file=sys.stderr)
        return 2

    pkgs = parse_package_lock(p) if p.name.endswith(".json") else parse_requirements(p)
    osv = client or OSVClient(cache_path=args.cache)

    try:
        findings = osv.query_batch(pkgs)
    except Exception as exc:
        print(f"Error querying OSV API: {exc}", file=sys.stderr)
        return 2

    print(format_findings(findings, as_json=args.json))

    threshold = SEV_ORDER[args.fail_on]
    if any(SEV_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
