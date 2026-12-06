# Baysöz Labs <baysozlabs@proton.me>
"""Unit tests for the deterministic classifier."""

from __future__ import annotations

import pytest

from baysoz_pqgate.classify import classify_algorithm, nist_quantum_level
from baysoz_pqgate.model import Category, QuantumStatus


@pytest.mark.parametrize(
    ("label", "family", "quantum", "key_bits"),
    [
        ("rsa-2048", "rsa", QuantumStatus.SHOR_VULNERABLE, 2048),
        ("RSA-3072", "rsa", QuantumStatus.SHOR_VULNERABLE, 3072),
        ("ecdsa-p256", "ecdsa", QuantumStatus.SHOR_VULNERABLE, 256),
        ("secp384r1", "ecdsa", QuantumStatus.SHOR_VULNERABLE, 384),
        ("ed25519", "eddsa", QuantumStatus.SHOR_VULNERABLE, None),
        ("ed448", "eddsa", QuantumStatus.SHOR_VULNERABLE, None),
        ("dsa-2048", "dsa", QuantumStatus.SHOR_VULNERABLE, None),
        ("x25519", "ecdh", QuantumStatus.SHOR_VULNERABLE, None),
        ("ffdhe2048", "dh", QuantumStatus.SHOR_VULNERABLE, None),
        ("ml-kem-768", "pqc-kem", QuantumStatus.PQC_SAFE, None),
        ("ML-DSA-65", "pqc-signature", QuantumStatus.PQC_SAFE, None),
        ("slh-dsa-sha2-128s", "pqc-signature", QuantumStatus.PQC_SAFE, None),
        ("x25519mlkem768", "hybrid", QuantumStatus.HYBRID, None),
        ("aes-256-gcm", "symmetric", QuantumStatus.GROVER_WEAKENED, 256),
        ("chacha20-poly1305", "symmetric", QuantumStatus.GROVER_WEAKENED, None),
        ("sha256", "hash", QuantumStatus.GROVER_WEAKENED, None),
        ("sha1", "broken", QuantumStatus.CLASSICALLY_BROKEN, None),
        ("3des", "broken", QuantumStatus.CLASSICALLY_BROKEN, None),
        ("frobnicate", "unknown", QuantumStatus.UNKNOWN, None),
    ],
)
def test_classification_table(
    label: str, family: str, quantum: QuantumStatus, key_bits: int | None
) -> None:
    algorithm = classify_algorithm(label)
    assert algorithm.family == family
    assert algorithm.quantum is quantum
    assert algorithm.key_bits == key_bits


def test_empty_label_is_unknown() -> None:
    algorithm = classify_algorithm("")
    assert algorithm.quantum is QuantumStatus.UNKNOWN
    assert algorithm.family == "unknown"


def test_category_override() -> None:
    algorithm = classify_algorithm("rsa-2048", category=Category.KEY_TRANSPORT)
    assert algorithm.category is Category.KEY_TRANSPORT


@pytest.mark.parametrize(
    ("label", "level"),
    [
        ("rsa-2048", 0),
        ("ed25519", 0),
        ("aes-256", 1),
        ("sha512", 1),
        ("x25519mlkem768", 3),
        ("ml-kem-768", 3),
        ("ml-kem-1024", 5),
        ("ml-dsa-44", 1),
    ],
)
def test_nist_quantum_level(label: str, level: int) -> None:
    assert nist_quantum_level(classify_algorithm(label)) == level


def test_ed25519_is_not_assumed_pqc_safe() -> None:
    assert classify_algorithm("ed25519").quantum is QuantumStatus.SHOR_VULNERABLE
