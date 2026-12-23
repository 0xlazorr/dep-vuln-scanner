"""Data models for Dependency Vulnerability Scanner."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str


@dataclass(frozen=True)
class Finding:
    package: str
    version: str
    id: str
    severity: str
    fixed_in: str | None
    summary: str = ""
