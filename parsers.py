"""Parsers for pinned requirements.txt and npm package-lock.json."""

import json
import re
import warnings
from pathlib import Path

from model import Package


def normalize_pypi_name(name: str) -> str:
    """Normalize a PyPI package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def parse_requirements(path: str | Path) -> list[Package]:
    pkgs: list[Package] = []
    seen: set[tuple[str, str]] = set()

    raw_lines = Path(path).read_text(encoding="utf-8").splitlines()
    logical_lines: list[str] = []
    buf = ""
    for raw in raw_lines:
        stripped = raw.split("#", 1)[0].strip()
        if stripped.endswith("\\"):
            buf += stripped[:-1].strip() + " "
        else:
            logical_lines.append((buf + stripped).strip())
            buf = ""
    if buf:
        logical_lines.append(buf.strip())

    for line in logical_lines:
        if not line or line.startswith("-"):
            continue
        # Remove PEP 508 environment markers and pip --hash options
        spec_part = line.split(";", 1)[0].strip()
        spec_part = re.split(r"\s+--hash[=\s]", spec_part)[0].strip()
        if "==" not in spec_part:
            warnings.warn(f"Skipping unpinned requirement: {spec_part}", stacklevel=2)
            continue
        raw_name, version = spec_part.split("==", 1)
        # Strip extras such as requests[security]
        base_name = raw_name.split("[", 1)[0].strip()
        norm_name = normalize_pypi_name(base_name)
        ver = version.strip()
        if norm_name and ver and (norm_name, ver) not in seen:
            seen.add((norm_name, ver))
            pkgs.append(Package(name=norm_name, version=ver, ecosystem="PyPI"))
    return pkgs


def parse_package_lock(path: str | Path) -> list[Package]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    pkgs: list[Package] = []
    seen: set[tuple[str, str]] = set()

    # npm lockfileVersion 2 & 3 "packages" map
    for pkg_path, info in data.get("packages", {}).items():
        if not pkg_path or not isinstance(info, dict) or "version" not in info:
            continue
        name = pkg_path.split("node_modules/")[-1].strip("/")
        ver = str(info["version"]).strip()
        if name and ver and (name, ver) not in seen:
            seen.add((name, ver))
            pkgs.append(Package(name=name, version=ver, ecosystem="npm"))

    # npm lockfileVersion 1 recursive "dependencies" tree
    def _walk_deps(deps: dict) -> None:
        for name, info in deps.items():
            if not isinstance(info, dict):
                continue
            ver = str(info.get("version", "")).strip()
            if name and ver and (name, ver) not in seen:
                seen.add((name, ver))
                pkgs.append(Package(name=name, version=ver, ecosystem="npm"))
            if isinstance(info.get("dependencies"), dict):
                _walk_deps(info["dependencies"])

    if isinstance(data.get("dependencies"), dict):
        _walk_deps(data["dependencies"])
    return pkgs
