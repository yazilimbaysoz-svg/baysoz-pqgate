# Baysöz Labs <baysozlabs@proton.me>
"""Finding evaluation and gate behaviour."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from baysoz_pqgate.findings import evaluate_assets
from baysoz_pqgate.model import (
    Algorithm,
    Asset,
    AssetKind,
    Category,
    ParseIssue,
    QuantumStatus,
    Severity,
)
from baysoz_pqgate.scan import run_scan, should_fail
from baysoz_pqgate.waivers import load_waivers


def _rules(result: object) -> list[str]:
    return [finding.rule_id for finding in result.findings]


def _by_rule(result: object, rule_id: str) -> list[object]:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def test_rsa_findings_before_deadline(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa", key_size=2048, common_name="rsa.example")
    result = run_scan(tmp_path, as_of="2026-01-01")
    rules = _rules(result)
    assert "PQG001" in rules
    assert "PQG011" in rules
    quantum = _by_rule(result, "PQG001")[0]
    assert quantum.severity is Severity.MEDIUM
    assert quantum.witness_dict()["algorithm"] == "rsa-2048"
    lifetime = _by_rule(result, "PQG011")[0]
    assert lifetime.severity is Severity.HIGH


def test_rsa_findings_after_deadline(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa", key_size=2048)
    result = run_scan(tmp_path, as_of="2036-01-01")
    quantum = _by_rule(result, "PQG001")[0]
    assert quantum.severity is Severity.CRITICAL
    assert "PQG011" not in _rules(result)


def test_undersized_rsa_is_flagged(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa1024.pem", kind="rsa", key_size=1024)
    result = run_scan(tmp_path, as_of="2026-01-01")
    weak = _by_rule(result, "PQG002")
    assert weak
    assert weak[0].witness_dict()["key_bits"] == "1024"


def test_ed25519_is_quantum_vulnerable(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "ed.pem", kind="ed25519")
    result = run_scan(tmp_path, as_of="2026-01-01")
    quantum = _by_rule(result, "PQG001")
    assert quantum
    assert any("ed25519" in finding.message for finding in quantum)


def test_weak_tls_configuration(tls_factory: object, tmp_path: Path) -> None:
    tls_factory(
        tmp_path / "tls.conf",
        "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
        "ssl_ciphers AES256-SHA:ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA;\n",
    )
    result = run_scan(tmp_path, as_of="2026-01-01")
    assert len(_by_rule(result, "PQG004")) == 2
    assert len(_by_rule(result, "PQG005")) == 1
    assert len(_by_rule(result, "PQG007")) == 1
    assert not _by_rule(result, "PQG006")


def test_pq_requirement_after_cnsa_deadline(tls_factory: object, tmp_path: Path) -> None:
    tls_factory(
        tmp_path / "tls.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n",
    )
    result = run_scan(tmp_path, policy="cnsa-2.0", as_of="2034-06-01")
    pq = _by_rule(result, "PQG006")
    assert len(pq) == 1
    assert pq[0].witness_dict()["required_by"] == "2033-12-31"


def test_hybrid_group_satisfies_pq_requirement(tls_factory: object, tmp_path: Path) -> None:
    tls_factory(
        tmp_path / "tls.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n"
        "ssl_ecdh_curve X25519MLKEM768:X25519;\n",
    )
    result = run_scan(tmp_path, policy="cnsa-2.0", as_of="2034-06-01")
    assert not _by_rule(result, "PQG006")


def test_active_waiver_suppresses(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    waiver = [
        {
            "rule_id": "*",
            "path": "*.pem",
            "reason": "tracked migration ticket PQ-42",
            "expires": "2030-01-01",
        }
    ]
    waiver_path = tmp_path / "waivers.json"
    waiver_path.write_text(json.dumps(waiver), encoding="utf-8")
    result = run_scan(tmp_path, as_of="2026-01-01", waivers_path=waiver_path)
    assert result.findings == ()


def test_expired_waiver_is_reported(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    waiver = [
        {
            "rule_id": "PQG001",
            "path": "*.pem",
            "reason": "stale exception",
            "expires": "2020-01-01",
        }
    ]
    waiver_path = tmp_path / "waivers.json"
    waiver_path.write_text(json.dumps(waiver), encoding="utf-8")
    result = run_scan(tmp_path, as_of="2026-01-01", waivers_path=waiver_path)
    expired = _by_rule(result, "PQG010")
    assert len(expired) == 1
    assert expired[0].witness_dict()["expired"] == "2020-01-01"


def test_invalid_waiver_schema_rejected(tmp_path: Path) -> None:
    waiver_path = tmp_path / "waivers.json"
    waiver_path.write_text(json.dumps([{"rule_id": "PQG001"}]), encoding="utf-8")
    try:
        load_waivers(waiver_path)
    except ValueError as exc:
        assert "missing keys" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_parse_issue_mapping() -> None:
    findings = evaluate_assets(
        (),
        (
            ParseIssue("a", "encrypted private key was not inspected"),
            ParseIssue("b", "unrecognised payload"),
        ),
        "nist-ir-8547",
        date(2026, 1, 1),
    )
    assert {finding.rule_id for finding in findings} == {"PQG012", "PQG013"}


def test_unknown_algorithm_flagged() -> None:
    algorithm = Algorithm("frobnicate", "unknown", Category.SIGNATURE, QuantumStatus.UNKNOWN)
    asset = Asset(
        kind=AssetKind.CERTIFICATE,
        path="x.pem",
        identifier="x",
        algorithms=(algorithm,),
    )
    findings = evaluate_assets((asset,), (), "nist-ir-8547", date(2026, 1, 1))
    assert [finding.rule_id for finding in findings] == ["PQG014"]


def test_scan_is_deterministic(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "a.pem", kind="rsa")
    cert_factory(tmp_path / "b.pem", kind="ed25519")
    first = run_scan(tmp_path, as_of="2026-01-01")
    second = run_scan(tmp_path, as_of="2026-01-01")
    assert first.findings == second.findings
    assert first.assets == second.assets


def test_should_fail_thresholds(cert_factory: object, tmp_path: Path) -> None:
    cert_factory(tmp_path / "rsa.pem", kind="rsa")
    result = run_scan(tmp_path, as_of="2026-01-01")
    assert should_fail(result.findings, "medium")
    assert should_fail(result.findings, "high")
    assert not should_fail(result.findings, "critical")
    assert not should_fail(result.findings, "none")
