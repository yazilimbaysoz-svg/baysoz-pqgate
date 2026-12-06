# Baysöz Labs <baysozlabs@proton.me>
"""Parsing tests using real cryptography-generated inputs."""

from __future__ import annotations

from pathlib import Path

from baysoz_pqgate.model import AssetKind, QuantumStatus
from baysoz_pqgate.parsing import discover, parse_file


def _algorithms(asset: object) -> dict[str, object]:
    return {algorithm.field: algorithm for algorithm in asset.algorithms}


def test_parse_rsa_certificate(cert_factory: object, tmp_path: Path) -> None:
    path = cert_factory(tmp_path / "rsa.pem", kind="rsa", key_size=2048, common_name="rsa.example")
    assets, issues = parse_file(path)
    assert issues == []
    assert len(assets) == 1
    asset = assets[0]
    assert asset.kind is AssetKind.CERTIFICATE
    assert asset.identifier.startswith("rsa.example")
    assert asset.not_after.startswith("2040")
    algorithms = _algorithms(asset)
    public_key = algorithms["subject_public_key"]
    assert public_key.family == "rsa"
    assert public_key.key_bits == 2048
    signature_hash = algorithms["signature_hash"]
    assert signature_hash.quantum is QuantumStatus.GROVER_WEAKENED


def test_parse_ec_certificate(cert_factory: object, tmp_path: Path) -> None:
    path = cert_factory(tmp_path / "ec.pem", kind="ec", common_name="ec.example")
    assets, _ = parse_file(path)
    public_key = _algorithms(assets[0])["subject_public_key"]
    assert public_key.family == "ecdsa"
    assert public_key.key_bits == 256


def test_parse_ed25519_certificate(cert_factory: object, tmp_path: Path) -> None:
    path = cert_factory(tmp_path / "ed.pem", kind="ed25519", common_name="ed.example")
    assets, _ = parse_file(path)
    algorithms = _algorithms(assets[0])
    assert set(algorithms) == {"subject_public_key"}
    assert algorithms["subject_public_key"].family == "eddsa"
    assert algorithms["subject_public_key"].quantum is QuantumStatus.SHOR_VULNERABLE


def test_parse_private_key(key_factory: object, tmp_path: Path) -> None:
    path = key_factory(tmp_path / "server.key", kind="rsa", key_size=2048)
    assets, issues = parse_file(path)
    assert issues == []
    assert len(assets) == 1
    assert assets[0].kind is AssetKind.PRIVATE_KEY
    assert _algorithms(assets[0])["private_key"].family == "rsa"


def test_parse_csr(csr_factory: object, tmp_path: Path) -> None:
    path = csr_factory(tmp_path / "request.csr", kind="rsa")
    assets, issues = parse_file(path)
    assert issues == []
    assert len(assets) == 1
    assert assets[0].kind is AssetKind.CSR


def test_parse_pem_bundle(cert_factory: object, key_factory: object, tmp_path: Path) -> None:
    certificate = cert_factory(tmp_path / "cert.pem", kind="rsa")
    key = key_factory(tmp_path / "key.pem", kind="ec")
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(certificate.read_bytes() + b"\n" + key.read_bytes())
    assets, issues = parse_file(bundle)
    assert issues == []
    assert {asset.kind for asset in assets} == {AssetKind.CERTIFICATE, AssetKind.PRIVATE_KEY}


def test_unparseable_file_reports_issue(tmp_path: Path) -> None:
    path = tmp_path / "garbage.pem"
    path.write_bytes(b"this is not a certificate")
    assets, issues = parse_file(path)
    assert assets == []
    assert len(issues) == 1
    assert "unrecognised DER payload" in issues[0].message


def test_parse_tls_config(tls_factory: object, tmp_path: Path) -> None:
    path = tls_factory(
        tmp_path / "tls.conf",
        "server {\n"
        "  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
        "  ssl_ciphers AES256-SHA:ECDHE-RSA-AES256-GCM-SHA384;\n"
        "  ssl_ecdh_curve X25519:secp256r1;\n"
        "}\n",
    )
    assets, issues = parse_file(path)
    assert issues == []
    assert len(assets) == 1
    asset = assets[0]
    assert asset.kind is AssetKind.TLS_CONFIG
    assert "TLSv1.1" in asset.get_extra("protocols")
    assert "AES256-SHA" in asset.get_extra("ciphers")
    assert "X25519" in asset.get_extra("curves")
    assert "TLSv1.1" in asset.get_extra("legacy_tokens")
    assert asset.get_extra("pq_tokens") == ""


def test_tls_config_without_directives_reports_issue(tmp_path: Path) -> None:
    path = tmp_path / "empty.conf"
    path.write_text("server { listen 443 ssl; }\n", encoding="utf-8")
    assets, issues = parse_file(path)
    assert assets == []
    assert "no recognised TLS directives" in issues[0].message


def test_discover_is_sorted_and_filters(tmp_path: Path) -> None:
    (tmp_path / "b.pem").write_bytes(b"x")
    (tmp_path / "a.conf").write_text("ssl_protocols TLSv1.2;\n", encoding="utf-8")
    (tmp_path / "ignore.txt").write_text("nothing", encoding="utf-8")
    files, issues = discover(tmp_path)
    assert issues == []
    assert [path.name for path in files] == ["a.conf", "b.pem"]


def test_discover_missing_path(tmp_path: Path) -> None:
    files, issues = discover(tmp_path / "missing")
    assert files == []
    assert issues and "does not exist" in issues[0].message
