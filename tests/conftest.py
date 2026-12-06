# Baysöz Labs <baysozlabs@proton.me>
"""Shared fixtures: real certificates, keys, CSRs and TLS configs."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Callable

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa
from cryptography.x509.oid import NameOID

_KEY_FACTORIES: dict[str, Callable[[int], object]] = {
    "rsa": lambda bits: rsa.generate_private_key(public_exponent=65537, key_size=bits),
    "ec": lambda _bits: ec.generate_private_key(ec.SECP256R1()),
    "ed25519": lambda _bits: ed25519.Ed25519PrivateKey.generate(),
    "ed448": lambda _bits: ed448.Ed448PrivateKey.generate(),
}


def _new_key(kind: str, key_size: int) -> object:
    try:
        factory = _KEY_FACTORIES[kind]
    except KeyError as exc:
        raise ValueError(f"unsupported key kind {kind!r}") from exc
    return factory(key_size)


def _sign(builder: x509.CertificateBuilder, key: object) -> x509.Certificate:
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return builder.sign(key, None)
    return builder.sign(key, hashes.SHA256())


def _subject(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


@pytest.fixture
def cert_factory() -> Callable[..., Path]:
    def _make(
        path: Path,
        *,
        kind: str = "rsa",
        key_size: int = 2048,
        common_name: str = "example.test",
        not_after_year: int = 2040,
    ) -> Path:
        key = _new_key(kind, key_size)
        subject = _subject(common_name)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc))
            .not_valid_after(dt.datetime(not_after_year, 1, 1, tzinfo=dt.timezone.utc))
        )
        certificate = _sign(builder, key)
        path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        return path

    return _make


@pytest.fixture
def key_factory() -> Callable[..., Path]:
    def _make(path: Path, *, kind: str = "rsa", key_size: int = 2048) -> Path:
        key = _new_key(kind, key_size)
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return path

    return _make


@pytest.fixture
def csr_factory() -> Callable[..., Path]:
    def _make(path: Path, *, kind: str = "rsa", key_size: int = 2048) -> Path:
        key = _new_key(kind, key_size)
        builder = x509.CertificateSigningRequestBuilder().subject_name(
            _subject("csr.example.test")
        )
        if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
            request = builder.sign(key, None)
        else:
            request = builder.sign(key, hashes.SHA256())
        path.write_bytes(request.public_bytes(serialization.Encoding.PEM))
        return path

    return _make


@pytest.fixture
def tls_factory() -> Callable[..., Path]:
    def _make(path: Path, body: str) -> Path:
        path.write_text(body, encoding="utf-8")
        return path

    return _make
