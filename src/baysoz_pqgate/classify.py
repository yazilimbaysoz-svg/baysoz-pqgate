# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic algorithm classification.

The classifier is intentionally table-driven and side-effect free. It never
guesses: unknown inputs are reported as ``QuantumStatus.UNKNOWN`` so the gate
can surface them instead of silently treating them as safe.
"""

from __future__ import annotations

import re

from .model import Algorithm, Category, QuantumStatus

_PQC_KEM_TOKENS = (
    "ml-kem",
    "mlkem",
    "kyber",
    "hqc",
    "bike",
    "frodo",
    "ntru",
    "mceliece",
    "sike",
)
_PQC_SIG_TOKENS = (
    "ml-dsa",
    "mldsa",
    "dilithium",
    "slh-dsa",
    "slhdsa",
    "sphincs",
    "fn-dsa",
    "falcon",
    "rainbow",
)
_HYBRID_TOKENS = (
    "x25519mlkem",
    "x25519kyber",
    "x25519_mlkem",
    "x25519_kyber",
    "secp256r1mlkem",
    "secp256r1kyber",
    "p256mlkem",
    "p256_kyber",
    "mlkem768x25519",
)
_BROKEN_TOKENS = (
    "3des",
    "tripledes",
    "des-cbc",
    "des-ede",
    "rc4",
    "rc2",
    "md5",
    "sha1",
    "sha-1",
    "null",
    "export",
)
_SYMMETRIC_TOKENS = ("aes", "chacha", "aria", "camellia", "sm4")
_HASH_TOKENS = ("sha-3", "sha3", "sha256", "sha-256", "sha384", "sha-384", "sha512", "sha-512")
_EC_CURVES = {
    "p-256": 256,
    "p256": 256,
    "prime256v1": 256,
    "secp256r1": 256,
    "p-384": 384,
    "p384": 384,
    "secp384r1": 384,
    "p-521": 521,
    "p521": 521,
    "secp521r1": 521,
    "secp256k1": 256,
    "brainpoolp256r1": 256,
    "brainpoolp384r1": 384,
}

_RSA_BITS = re.compile(r"rsa[-_ ]?(?:with[-_ ]?)?(\d{3,5})")
_AES_BITS = re.compile(r"aes[-_ ]?(\d{2,4})")
_DIGITS = re.compile(r"(\d{3,5})")


def _normalise(name: str) -> str:
    return name.strip().lower().replace(" ", "-")


def _has_token(haystack: str, tokens: tuple[str, ...]) -> bool:
    return any(token in haystack for token in tokens)


def _extract_rsa_bits(text: str) -> int | None:
    match = _RSA_BITS.search(text)
    if match:
        return int(match.group(1))
    return None


def _extract_ec_bits(text: str) -> int | None:
    for curve, bits in _EC_CURVES.items():
        if curve in text:
            return bits
    return None


def _classical_bits_for_rsa(key_bits: int | None) -> int | None:
    if key_bits is None:
        return None
    if key_bits < 2048:
        return 80
    if key_bits < 3072:
        return 112
    if key_bits < 4096:
        return 128
    return 152


def classify_algorithm(
    name: str,
    *,
    key_bits: int | None = None,
    category: Category | None = None,
    field: str = "algorithm",
) -> Algorithm:
    """Classify a single algorithm label into a quantum-resistance record."""

    text = _normalise(name)
    if not text:
        return Algorithm(
            name=name or "unknown",
            family="unknown",
            category=category or Category.SIGNATURE,
            quantum=QuantumStatus.UNKNOWN,
            key_bits=key_bits,
            field=field,
            note="empty algorithm label",
        )

    if _has_token(text, _HYBRID_TOKENS):
        return Algorithm(
            name=name,
            family="hybrid",
            category=category or Category.KEY_AGREEMENT,
            quantum=QuantumStatus.HYBRID,
            key_bits=key_bits,
            field=field,
            note="classical + post-quantum hybrid key establishment",
        )

    if _has_token(text, _PQC_KEM_TOKENS):
        return Algorithm(
            name=name,
            family="pqc-kem",
            category=category or Category.KEM,
            quantum=QuantumStatus.PQC_SAFE,
            key_bits=key_bits,
            field=field,
            note="NIST post-quantum key encapsulation mechanism",
        )

    if _has_token(text, _PQC_SIG_TOKENS):
        return Algorithm(
            name=name,
            family="pqc-signature",
            category=category or Category.SIGNATURE,
            quantum=QuantumStatus.PQC_SAFE,
            key_bits=key_bits,
            field=field,
            note="NIST post-quantum digital signature",
        )

    if _has_token(text, _BROKEN_TOKENS):
        sym_category = category
        if sym_category is None:
            sym_category = (
                Category.HASH if ("sha1" in text or "md5" in text) else Category.SYMMETRIC
            )
        return Algorithm(
            name=name,
            family="broken",
            category=sym_category,
            quantum=QuantumStatus.CLASSICALLY_BROKEN,
            key_bits=key_bits,
            field=field,
            note="broken by classical cryptanalysis; no post-quantum migration path",
        )

    if text.startswith("rsa") or "rsa" in text:
        bits = key_bits if key_bits is not None else _extract_rsa_bits(text)
        return Algorithm(
            name=name,
            family="rsa",
            category=category or Category.SIGNATURE,
            quantum=QuantumStatus.SHOR_VULNERABLE,
            key_bits=bits,
            classical_bits=_classical_bits_for_rsa(bits),
            field=field,
            note="factoring is broken by Shor's algorithm",
        )

    if text in {"dsa", "dsa-2048", "dsa-3072"} or text.startswith("dsa"):
        return Algorithm(
            name=name,
            family="dsa",
            category=category or Category.SIGNATURE,
            quantum=QuantumStatus.SHOR_VULNERABLE,
            key_bits=key_bits,
            field=field,
            note="discrete logarithm is broken by Shor's algorithm",
        )

    if text.startswith("ed25519") or text.startswith("ed448") or text.startswith("eddsa"):
        named = "ed448" if "448" in text else "ed25519"
        return Algorithm(
            name=name,
            family="eddsa",
            category=category or Category.SIGNATURE,
            quantum=QuantumStatus.SHOR_VULNERABLE,
            key_bits=key_bits,
            classical_bits=224 if named == "ed448" else 128,
            field=field,
            note="elliptic-curve discrete log is broken by Shor's algorithm",
        )

    if text.startswith(("x25519", "x448", "ecdh", "ecdhe")):
        return Algorithm(
            name=name,
            family="ecdh",
            category=category or Category.KEY_AGREEMENT,
            quantum=QuantumStatus.SHOR_VULNERABLE,
            key_bits=key_bits,
            field=field,
            note="elliptic-curve key agreement is broken by Shor's algorithm",
        )

    if text.startswith(("dh", "diffie", "ffdhe")):
        return Algorithm(
            name=name,
            family="dh",
            category=category or Category.KEY_AGREEMENT,
            quantum=QuantumStatus.SHOR_VULNERABLE,
            key_bits=key_bits,
            field=field,
            note="finite-field key agreement is broken by Shor's algorithm",
        )

    if text.startswith(("ec", "ecdsa", "secp", "brainpool", "prime256")) or _extract_ec_bits(text):
        bits = key_bits if key_bits is not None else _extract_ec_bits(text)
        return Algorithm(
            name=name,
            family="ecdsa",
            category=category or Category.SIGNATURE,
            quantum=QuantumStatus.SHOR_VULNERABLE,
            key_bits=bits,
            classical_bits=bits // 2 if bits else None,
            field=field,
            note="elliptic-curve discrete log is broken by Shor's algorithm",
        )

    if _has_token(text, _SYMMETRIC_TOKENS):
        bits = key_bits if key_bits is not None else _extract_aes_bits(text)
        return Algorithm(
            name=name,
            family="symmetric",
            category=category or Category.SYMMETRIC,
            quantum=QuantumStatus.GROVER_WEAKENED,
            key_bits=bits,
            classical_bits=bits,
            field=field,
            note="Grover's algorithm halves effective key strength; not broken",
        )

    if _has_token(text, _HASH_TOKENS) or text in {"sha", "sha2"}:
        return Algorithm(
            name=name,
            family="hash",
            category=category or Category.HASH,
            quantum=QuantumStatus.GROVER_WEAKENED,
            key_bits=key_bits,
            field=field,
            note="Grover's algorithm weakens preimage resistance; collision resistance holds",
        )

    return Algorithm(
        name=name,
        family="unknown",
        category=category or Category.SIGNATURE,
        quantum=QuantumStatus.UNKNOWN,
        key_bits=key_bits,
        field=field,
        note="algorithm not present in the deterministic knowledge base",
    )


def _extract_aes_bits(text: str) -> int | None:
    match = _AES_BITS.search(text)
    if match:
        return int(match.group(1))
    digits = _DIGITS.search(text)
    if digits:
        value = int(digits.group(1))
        if value in {128, 192, 256}:
            return value
    return None


def classify_signature_hash(name: str) -> Algorithm:
    """Classify the hash component of a signature algorithm."""

    return classify_algorithm(name, category=Category.HASH, field="signature_hash")


def nist_quantum_level(algorithm: Algorithm) -> int:
    """Map an algorithm to the CBOM 0-5 NIST quantum security scale."""

    text = _normalise(algorithm.name)
    if algorithm.quantum is QuantumStatus.PQC_SAFE:
        if any(token in text for token in ("1024", "87", "5")):
            return 5
        if any(token in text for token in ("768", "65", "3")):
            return 3
        if any(token in text for token in ("512", "44", "1")):
            return 1
        return 3
    if algorithm.quantum is QuantumStatus.HYBRID:
        return 3
    if algorithm.quantum is QuantumStatus.GROVER_WEAKENED:
        return 1
    return 0
