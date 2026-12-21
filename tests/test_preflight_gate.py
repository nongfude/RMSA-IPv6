import json
import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments"))
import preflight_gate as gate


def test_no_report_blocks_formal_experiment(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "REPORT", tmp_path / "missing.json")
    with pytest.raises(RuntimeError, match="no preflight"):
        gate.require_validated_setup()


def test_blocked_report_blocks_formal_experiment(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"status": "BLOCKED"}))
    monkeypatch.setattr(gate, "REPORT", report)
    with pytest.raises(RuntimeError, match="unresolved findings"):
        gate.require_validated_setup()


def test_source_drift_blocks_formal_experiment(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"status": "READY", "source_sha256": "old"}))
    monkeypatch.setattr(gate, "REPORT", report)
    monkeypatch.setattr(gate, "source_fingerprint", lambda: "new")
    with pytest.raises(RuntimeError, match="source/configuration changed"):
        gate.require_validated_setup()


def test_only_validated_unchanged_source_passes_gate(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"status": "READY", "source_sha256": "same"}))
    monkeypatch.setattr(gate, "REPORT", report)
    monkeypatch.setattr(gate, "source_fingerprint", lambda: "same")
    gate.require_validated_setup()
