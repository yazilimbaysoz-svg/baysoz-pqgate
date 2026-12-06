# Baysöz Labs <baysozlabs@proton.me>
"""Supreme Grand Jury Tribunal.

These are live adversarial integration tests, not mocks. They generate real X.509
material, real CSRs and hostile TLS configuration files, then execute the public
scan/inventory/validate/SARIF surfaces and assert the evidence.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

from baysoz_pqgate.cbom import build_cbom, validate_cbom
from baysoz_pqgate.cli import main
from baysoz_pqgate.scan import run_scan, should_fail


def _rules(result: object) -> set[str]:
    return {finding.rule_id for finding in result.findings}


def test_tribunal_real_certificate_matrix(
    cert_factory: object,
    csr_factory: object,
    key_factory: object,
    tmp_path: Path,
) -> None:
    cert_factory(tmp_path / "rsa2048.pem", kind="rsa", key_size=2048, common_name="rsa.test")
    cert_factory(tmp_path / "rsa1024.pem", kind="rsa", key_size=1024, common_name="weak.test")
    cert_factory(tmp_path / "ec.pem", kind="ec", common_name="ec.test")
    cert_factory(tmp_path / "ed.pem", kind="ed25519", common_name="ed.test")
    csr_factory(tmp_path / "request.csr", kind="ec")
    key_factory(tmp_path / "server.key", kind="rsa")

    result = run_scan(tmp_path, as_of="2026-01-01")
    rules = _rules(result)
    assert {"PQG001", "PQG002", "PQG011"}.issubset(rules)
    assert "PQG014" not in rules
    assert len(result.assets) == 6
    for finding in result.findings:
        assert finding.message
        assert finding.path
        assert finding.witness
        assert finding.remediation


def test_tribunal_ed25519_is_not_hallucinated_safe(
    cert_factory: object, tmp_path: Path
) -> None:
    cert_factory(tmp_path / "ed.pem", kind="ed25519", common_name="ed.test")
    result = run_scan(tmp_path, as_of="2026-01-01")
    messages = " ".join(finding.message for finding in result.findings)
    assert "ed25519" in messages
    assert any("ed25519" in finding.message for finding in result.findings)


def test_tribunal_tls_adversarial_and_hybrid(
    tls_factory: object, tmp_path: Path
) -> None:
    weak = tmp_path / "weak"
    weak.mkdir()
    tls_factory(
        weak / "legacy.conf",
        "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
        "ssl_ciphers AES256-SHA:ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA;\n",
    )
    weak_result = run_scan(weak, policy="nist-ir-8547", as_of="2026-01-01")
    weak_rules = _rules(weak_result)
    assert {"PQG004", "PQG005", "PQG007"}.issubset(weak_rules)
    assert should_fail(weak_result.findings, "high")

    modern = tmp_path / "modern"
    modern.mkdir()
    tls_factory(
        modern / "hybrid.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n"
        "ssl_ecdh_curve X25519MLKEM768:X25519;\n",
    )
    modern_result = run_scan(modern, policy="cnsa-2.0", as_of="2034-06-01")
    assert "PQG006" not in _rules(modern_result)

    classical = tmp_path / "classical"
    classical.mkdir()
    tls_factory(
        classical / "only-classical.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n",
    )
    classical_result = run_scan(classical, policy="cnsa-2.0", as_of="2034-06-01")
    assert "PQG006" in _rules(classical_result)


def test_tribunal_deadline_escalation(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa", key_size=2048)
    early = run_scan(tmp_path, as_of="2026-01-01")
    late = run_scan(tmp_path, as_of="2036-01-01")
    early_quantum = [f for f in early.findings if f.rule_id == "PQG001"][0]
    late_quantum = [f for f in late.findings if f.rule_id == "PQG001"][0]
    assert early_quantum.severity.value == "medium"
    assert late_quantum.severity.value == "critical"
    assert "PQG011" in _rules(early)
    assert "PQG011" not in _rules(late)


def test_tribunal_waivers_cbom_and_sarif(
    cert_factory: object, tmp_path: Path
) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    waiver_path = tmp_path / "waiver.json"
    waiver_path.write_text(
        json.dumps(
            [
                {
                    "rule_id": "*",
                    "path": "*.pem",
                    "reason": "tribunal exception",
                    "expires": "2030-01-01",
                }
            ]
        ),
        encoding="utf-8",
    )
    waived = run_scan(tmp_path, as_of="2026-01-01", waivers_path=waiver_path)
    assert waived.findings == ()

    cbom = build_cbom(run_scan(tmp_path, as_of="2026-01-01"))
    assert validate_cbom(cbom) == ()
    assert cbom["metadata"]["tools"]["components"][0]["publisher"] == "Baysöz Labs"

    sarif_path = tmp_path / "tribunal.sarif"
    code = main(
        [
            "scan",
            str(tmp_path),
            "--as-of",
            "2026-01-01",
            "--format",
            "sarif",
            "--fail-on",
            "high",
            "--output",
            str(sarif_path),
        ]
    )
    assert code == 1
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert sarif["runs"][0]["results"]


def test_tribunal_is_offline(
    monkeypatch: object, cert_factory: object, tmp_path: Path
) -> None:
    def _blocked(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access attempted during offline scan")

    monkeypatch.setattr(socket, "socket", _blocked)  # type: ignore[attr-defined]
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    result = run_scan(tmp_path, as_of="2026-01-01")
    assert result.findings


def test_tribunal_has_no_stubs() -> None:
    markers = ("NotImplementedError", "TODO:", "FIXME:", "raise NotImplemented")
    source_root = Path(__file__).resolve().parents[1] / "src"
    for path in source_root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for marker in markers:
            assert marker not in text, f"stub marker {marker!r} found in {path}"
