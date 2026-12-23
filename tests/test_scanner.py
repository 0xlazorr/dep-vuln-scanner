"""Tests for Dependency Vulnerability Scanner."""

import json
import sys
import urllib.error
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cli import main as cli_main
from model import Package
from osv_client import OSVClient, score_cvss_v3
from parsers import parse_package_lock, parse_requirements


def test_parse_requirements_markers_extras_and_warn(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# comment\nRequests[security]==2.25.0 ; python_version >= '3.8' --hash=sha256:abcd\nflask>=2.0\n",
        encoding="utf-8",
    )
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        pkgs = parse_requirements(req)
        assert len(w) == 1
    assert pkgs == [Package(name="requests", version="2.25.0", ecosystem="PyPI")]


def test_parse_package_lock_nested_and_scoped(tmp_path: Path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps({
            "packages": {
                "": {"name": "app", "version": "1.0.0"},
                "node_modules/@babel/core": {"version": "7.20.0"},
                "node_modules/express/node_modules/qs": {"version": "6.7.0"},
            }
        }),
        encoding="utf-8",
    )
    pkgs = parse_package_lock(lock)
    assert {p.name for p in pkgs} == {"@babel/core", "qs"}


def test_cvss_v3_scoring():
    assert score_cvss_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert score_cvss_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert score_cvss_v3("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N") == 3.1


def test_osv_batch_hydration_earliest_fix_cache_and_cli_exit_codes(tmp_path: Path):
    calls: list[str] = []

    def fake_http(url: str, payload: bytes | None) -> dict:
        calls.append(url)
        if url.endswith("/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-test-1", "modified": "2026-01-01T00:00:00Z"}]}]}
        if url.endswith("/vulns/GHSA-test-1"):
            return {
                "id": "GHSA-test-1",
                "summary": "Credential leak on redirect",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                "affected": [
                    {
                        "package": {"name": "requests", "ecosystem": "PyPI"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.0"}, {"fixed": "2.31.0"}]}],
                    }
                ],
            }
        raise AssertionError(f"Unexpected URL: {url}")

    cache_file = tmp_path / "osv_cache.json"
    client = OSVClient(cache_path=cache_file, http_fn=fake_http)
    findings = client.query_batch([Package("requests", "2.25.0", "PyPI")])
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].fixed_in == "2.31.0"
    assert findings[0].summary == "Credential leak on redirect"
    assert len(calls) == 2

    # Second run hits 24h local cache and makes zero HTTP calls
    client2 = OSVClient(cache_path=cache_file, http_fn=fake_http)
    findings2 = client2.query_batch([Package("requests", "2.25.0", "PyPI")])
    assert findings2 == findings
    assert len(calls) == 2

    # CLI exits 1 on --fail-on high, and exits 2 loudly when OSV is unreachable
    req = tmp_path / "req.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")
    assert cli_main([str(req), "--fail-on", "high"], client=client2) == 1

    def dead_http(url: str, payload: bytes | None) -> dict:
        raise urllib.error.URLError("network down")

    dead_client = OSVClient(cache_path=tmp_path / "empty.json", http_fn=dead_http, max_retries=0)
    assert cli_main([str(req), "--fail-on", "high"], client=dead_client) == 2
