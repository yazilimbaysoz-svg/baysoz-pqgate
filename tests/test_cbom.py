# Baysöz Labs <baysozlabs@proton.me>
"""CycloneDX CBOM generation and validation tests."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_pqgate.cbom import build_cbom, validate_cbom
from baysoz_pqgate.scan import run_scan


def _scan(tmp_path: Path, cert_factory: object, tls_factory: object) -> object:
    cert_factory(tmp_path / "rsa.pem", kind="rsa", key_size=2048, common_name="rsa.example")
    tls_factory(
        tmp_path / "tls.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n",
    )
    return run_scan(tmp_path, as_of="2026-01-01")


def test_build_cbom_structure(
    cert_factory: object, tls_factory: object, tmp_path: Path
) -> None:
    result = _scan(tmp_path, cert_factory, tls_factory)
    cbom = build_cbom(result)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert str(cbom["serialNumber"]).startswith("urn:uuid:")
    assert cbom["metadata"]["timestamp"] == "2026-01-01T00:00:00Z"
    components = cbom["components"]
    assert components
    refs = [component["bom-ref"] for component in components]
    assert refs == sorted(refs)
    for component in components:
        assert component["type"] == "cryptographic-asset"
        crypto = component["cryptoProperties"]
        assert crypto["assetType"] in {
            "certificate",
            "related-crypto-material",
            "protocol",
        }
        assert crypto["algorithmProperties"]["primitive"] in {
            "signature",
            "key-agreement",
            "kem",
            "block-cipher",
            "hash",
            "other",
        }


def test_cbom_is_deterministic(cert_factory: object, tls_factory: object, tmp_path: Path) -> None:
    result = _scan(tmp_path, cert_factory, tls_factory)
    first = json.dumps(build_cbom(result), sort_keys=True)
    second = json.dumps(build_cbom(result), sort_keys=True)
    assert first == second


def test_generated_cbom_validates(
    cert_factory: object, tls_factory: object, tmp_path: Path
) -> None:
    result = _scan(tmp_path, cert_factory, tls_factory)
    assert validate_cbom(build_cbom(result)) == ()


def test_invalid_cbom_reports_minimum_elements() -> None:
    findings = validate_cbom({"bomFormat": "CycloneDX"})
    fields = {finding.witness_dict()["field"] for finding in findings}
    assert "specVersion" in fields
    assert "serialNumber" in fields
    assert "version" in fields
    assert "metadata" in fields
    assert "components" in fields
    assert all(finding.rule_id == "PQG009" for finding in findings)


def test_non_object_cbom_rejected() -> None:
    findings = validate_cbom([1, 2, 3])
    assert len(findings) == 1
    assert findings[0].rule_id == "PQG009"


def test_component_missing_crypto_properties() -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z", "tools": {"components": []}},
        "components": [{"type": "cryptographic-asset", "name": "x", "bom-ref": "x"}],
    }
    findings = validate_cbom(payload)
    fields = {finding.witness_dict()["field"] for finding in findings}
    assert "cryptoProperties" in fields
