# dep-vuln-scanner

Python and npm lockfile vulnerability scanner powered by OSV.dev.

## Architecture

Parses pinned requirements.txt files (normalizing PEP 503 names, markers, and extras) and nested npm package-lock.json trees, queries OSV.dev in batches with 24-hour caching and vulnerability hydration, computes CVSS v3 base scores, and enforces CI severity exit thresholds.

## Usage & Verification

```bash
python cli.py requirements.txt --fail-on high
pytest -q tests/test_scanner.py
```
