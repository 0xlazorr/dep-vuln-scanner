"""Table and JSON report formatters for Dependency Vulnerability Scanner."""

import json
from dataclasses import asdict
from model import Finding


def format_findings(findings: list[Finding], as_json: bool = False) -> str:
    if as_json:
        return json.dumps([asdict(f) for f in findings], indent=2)
    if not findings:
        return "No known vulnerabilities found in scanned dependencies."
    lines = ["Potentially affected dependencies:"]
    for f in findings:
        fix = f.fixed_in or "unfixed"
        summary = f" - {f.summary}" if f.summary else ""
        lines.append(f"  {f.package}=={f.version} | {f.id} | {f.severity} | fixed_in={fix}{summary}")
    return "\n".join(lines)
