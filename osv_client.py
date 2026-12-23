"""OSV.dev single and batch API client with CVSS v3 scoring, retries, and 24h cache."""

import json
import math
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from model import Finding, Package
from parsers import normalize_pypi_name

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
CACHE_TTL = 86400.0
BATCH_LIMIT = 500


def score_cvss_v3(vector: str) -> float | None:
    """Compute CVSS v3.0/v3.1 Base Score from a vector string."""
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v

    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        scope = metrics["S"]
        pr_map = (
            {"N": 0.85, "L": 0.68, "H": 0.50}
            if scope == "C"
            else {"N": 0.85, "L": 0.62, "H": 0.27}
        )
        pr = pr_map[metrics["PR"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1.0 - (1.0 - cia[metrics["C"]]) * (1.0 - cia[metrics["I"]]) * (1.0 - cia[metrics["A"]])
        if iss <= 0.0:
            return 0.0
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        exploitability = 8.22 * av * ac * pr * ui
        raw = (impact + exploitability) if scope == "U" else 1.08 * (impact + exploitability)
        # CVSS roundup to 1 decimal place
        val = min(raw, 10.0)
        return math.ceil(round(val * 100000) / 10000.0) / 10.0
    except KeyError:
        return None


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "LOW"


def _version_sort_key(ver: str) -> tuple:
    parts = re.findall(r"\d+|[a-zA-Z]+", ver)
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts)


def _canonical_pkg_name(name: str, ecosystem: str) -> str:
    return normalize_pypi_name(name) if ecosystem.lower() == "pypi" else name.lower()


class OSVClient:
    def __init__(
        self,
        cache_path: str | Path | None = None,
        http_fn: Callable[[str, bytes | None], dict] | None = None,
        max_retries: int = 2,
    ) -> None:
        self.cache_path = Path(cache_path) if cache_path else None
        self._http_fn = http_fn or self._default_http
        self.max_retries = max_retries
        self.cache: dict[str, list] = {}
        if self.cache_path and self.cache_path.exists():
            try:
                self.cache = json.loads(self.cache_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self.cache = {}

    def _default_http(self, url: str, payload: bytes | None = None) -> dict:
        for attempt in range(self.max_retries + 1):
            try:
                req = urllib.request.Request(
                    url,
                    data=payload,
                    headers={"Content-Type": "application/json"} if payload else {},
                    method="POST" if payload is not None else "GET",
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    time.sleep(0.3 * (2**attempt))
                    continue
                raise
            except urllib.error.URLError:
                if attempt < self.max_retries:
                    time.sleep(0.3 * (2**attempt))
                    continue
                raise
        raise RuntimeError("Unreachable")

    def _save_cache(self) -> None:
        if self.cache_path:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self.cache), encoding="utf-8")

    def _hydrate_vuln(self, stub: dict, now: float) -> dict:
        if "affected" in stub or "severity" in stub or "summary" in stub:
            return stub
        vid = stub.get("id")
        if not vid:
            return stub
        vkey = f"vuln:{vid}"
        cached = self.cache.get(vkey)
        if cached and (now - cached[0]) < CACHE_TTL:
            return cached[1]
        full = self._http_fn(f"{OSV_VULN_URL}{vid}", None)
        self.cache[vkey] = [now, full]
        return full

    def query_single(self, pkg: Package) -> list[Finding]:
        payload = json.dumps(
            {"package": {"name": pkg.name, "ecosystem": pkg.ecosystem}, "version": pkg.version}
        ).encode("utf-8")
        body = self._http_fn(OSV_QUERY_URL, payload)
        return self._extract_findings(pkg, body.get("vulns", []))

    def query_batch(self, packages: list[Package]) -> list[Finding]:
        now = time.time()
        to_query: list[Package] = []
        findings: list[Finding] = []
        cache_dirty = False

        for pkg in packages:
            key = f"{pkg.ecosystem}:{_canonical_pkg_name(pkg.name, pkg.ecosystem)}:{pkg.version}"
            cached = self.cache.get(key)
            if cached and (now - cached[0]) < CACHE_TTL:
                findings.extend(self._extract_findings(pkg, cached[1]))
            else:
                to_query.append(pkg)

        for start in range(0, len(to_query), BATCH_LIMIT):
            chunk = to_query[start : start + BATCH_LIMIT]
            payload = json.dumps(
                {
                    "queries": [
                        {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                        for p in chunk
                    ]
                }
            ).encode("utf-8")
            body = self._http_fn(OSV_BATCH_URL, payload)
            for pkg, res in zip(chunk, body.get("results", [])):
                hydrated = [self._hydrate_vuln(v, now) for v in res.get("vulns", [])]
                key = f"{pkg.ecosystem}:{_canonical_pkg_name(pkg.name, pkg.ecosystem)}:{pkg.version}"
                self.cache[key] = [now, hydrated]
                cache_dirty = True
                findings.extend(self._extract_findings(pkg, hydrated))

        if cache_dirty:
            self._save_cache()
        return findings

    @staticmethod
    def _extract_severity(vuln: dict) -> str:
        best_score: float | None = None
        for s in vuln.get("severity", []):
            stype = s.get("type", "")
            raw_score = str(s.get("score", ""))
            if stype in ("CVSS_V3", "CVSS_V2"):
                sc = score_cvss_v3(raw_score)
                if sc is not None:
                    best_score = max(best_score or 0.0, sc)
        if best_score is not None:
            return severity_from_score(best_score)

        for container in (vuln.get("database_specific", {}), vuln.get("ecosystem_specific", {})):
            if isinstance(container, dict) and "severity" in container:
                label = str(container["severity"]).upper()
                if label == "MODERATE":
                    return "MEDIUM"
                if label in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                    return label
        return "MEDIUM"

    @staticmethod
    def _extract_earliest_fixed(pkg: Package, vuln: dict) -> str | None:
        target_name = _canonical_pkg_name(pkg.name, pkg.ecosystem)
        fixed_candidates: list[str] = []
        for aff in vuln.get("affected", []):
            aff_pkg = aff.get("package", {})
            if aff_pkg:
                aff_eco = str(aff_pkg.get("ecosystem", ""))
                aff_name = _canonical_pkg_name(str(aff_pkg.get("name", "")), aff_eco or pkg.ecosystem)
                if aff_eco and aff_eco.lower() != pkg.ecosystem.lower():
                    continue
                if aff_name and aff_name != target_name:
                    continue
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev and ev["fixed"]:
                        fixed_candidates.append(str(ev["fixed"]))
        if not fixed_candidates:
            return None
        return min(fixed_candidates, key=_version_sort_key)

    @classmethod
    def _extract_findings(cls, pkg: Package, vulns: list[dict]) -> list[Finding]:
        out: list[Finding] = []
        for v in vulns:
            sev = cls._extract_severity(v)
            fixed = cls._extract_earliest_fixed(pkg, v)
            summary = str(v.get("summary") or v.get("details", "")[:120]).strip()
            out.append(Finding(pkg.name, pkg.version, v.get("id", "UNKNOWN"), sev, fixed, summary))
        return out
