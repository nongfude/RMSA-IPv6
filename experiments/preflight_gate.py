"""Minimal reproducibility gate for formal experiment runs.

The gate checks that a local report exists, is marked READY, and was created
for the current source/configuration fingerprint.  It intentionally does not
read or validate experiment result data.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "results" / "preflight_report.json"


def source_fingerprint() -> str:
    digest = hashlib.sha256()
    for path in sorted(list((ROOT / "src").rglob("*.py")) +
                       list((ROOT / "config").rglob("*.yaml"))):
        digest.update(path.relative_to(ROOT).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def require_validated_setup() -> dict:
    if not REPORT.exists():
        raise RuntimeError("no preflight report")
    try:
        report = json.loads(REPORT.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("invalid preflight report") from exc
    if report.get("status") != "READY":
        raise RuntimeError("unresolved findings in preflight report")
    expected = report.get("source_sha256")
    if expected != source_fingerprint():
        raise RuntimeError("source/configuration changed since preflight")
    return report
