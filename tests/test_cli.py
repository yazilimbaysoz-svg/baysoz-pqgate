"""CLI integration tests (no subprocess, no network)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_pqgate.cli import main


def test_version_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "baysoz-pqgate 1.0.0" in output
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_help_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "Baysöz Labs" in output
    assert "scan" in output
    assert "inventory" in output


def test_explain_text(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "rsa-2048"]) == 0
    output = capsys.readouterr().out
    assert "shor-vulnerable" in output
    assert "NIST level: 0/5" in output
    assert "Baysöz Labs" in output


def test_explain_json_unknown(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "frobnicate", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["quantum_status"] == "unknown"
    assert payload["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"


def test_scan_gate_exit_codes(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    assert main(["scan", str(tmp_path), "--as-of", "2026-01-01", "--fail-on", "critical"]) == 0
    assert main(["scan", str(tmp_path), "--as-of", "2026-01-01", "--fail-on", "high"]) == 1


def test_scan_json(
    capsys: pytest.CaptureFixture[str], cert_factory: object, tmp_path: Path
) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    code = main(
        [
            "scan",
            str(tmp_path),
            "--as-of",
            "2026-01-01",
            "--format",
            "json",
            "--fail-on",
            "none",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert payload["scan"]["gate"] == "PASS"
    assert payload["findings"]


def test_scan_sarif_to_file(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    target = tmp_path / "report.sarif"
    code = main(
        [
            "scan",
            str(tmp_path),
            "--as-of",
            "2026-01-01",
            "--format",
            "sarif",
            "--fail-on",
            "none",
            "--output",
            str(target),
        ]
    )
    assert code == 0
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["name"] == "baysoz-pqgate"
    assert payload["runs"][0]["results"]


def test_inventory_and_validate_round_trip(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    cbom_path = tmp_path / "cbom.json"
    code = main(
        [
            "inventory",
            str(tmp_path),
            "--as-of",
            "2026-01-01",
            "--output",
            str(cbom_path),
        ]
    )
    assert code == 0
    cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    assert cbom["bomFormat"] == "CycloneDX"
    assert main(["validate", str(cbom_path)]) == 0


def test_validate_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    assert main(["validate", str(path)]) == 2


def test_validate_invalid_cbom(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"bomFormat": "CycloneDX"}), encoding="utf-8")
    assert main(["validate", str(path)]) == 1


def test_scan_missing_path(tmp_path: Path) -> None:
    assert main(["scan", str(tmp_path / "missing")]) == 2


def test_invalid_waiver_returns_usage_error(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    waiver_path = tmp_path / "waiver.json"
    waiver_path.write_text("{}", encoding="utf-8")
    code = main(["scan", str(tmp_path), "--waivers", str(waiver_path)])
    assert code == 2
