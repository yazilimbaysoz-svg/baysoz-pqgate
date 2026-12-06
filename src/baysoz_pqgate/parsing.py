# Baysöz Labs <baysozlabs@proton.me>
"""Offline parsers for certificates, keys, CSRs and TLS configuration files.

Parsing is best-effort but never destructive: unreadable or unsupported input
is surfaced as a :class:`ParseIssue` instead of being silently ignored.
"""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from .classify import classify_algorithm, classify_signature_hash
from .model import Algorithm, Asset, AssetKind, Category, ParseIssue

PEM_SUFFIXES = frozenset({".pem", ".crt", ".cer", ".cert", ".key", ".priv", ".csr", ".req", ".der"})
CONFIG_SUFFIXES = frozenset({".conf", ".cfg", ".nginx", ".tls"})
SUPPORTED_SUFFIXES = PEM_SUFFIXES | CONFIG_SUFFIXES

_PEM_BLOCK = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----",
    re.DOTALL,
)

_PROTO_DIRECTIVE = re.compile(r"^\s*ssl_protocols\s+([^;]+);", re.IGNORECASE | re.MULTILINE)
_CIPHER_DIRECTIVE = re.compile(r"^\s*ssl_ciphers\s+([^;]+);", re.IGNORECASE | re.MULTILINE)
_CURVE_DIRECTIVE = re.compile(
    r"^\s*ssl_ecdh_curve\s+([^;]+);",
    re.IGNORECASE | re.MULTILINE,
)
_MIN_VERSION = re.compile(
    r"^\s*(?:min_tls_version|tls_min_version|min_version|min_protocol_version)"
    r"\s*[=: ]\s*[\"']?([A-Za-z0-9.]+)",
    re.IGNORECASE | re.MULTILINE,
)
_LEGACY_PROTOCOL_TOKEN = re.compile(
    r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1(?!\.\d))\b",
    re.IGNORECASE,
)


def discover(root: Path) -> tuple[list[Path], list[ParseIssue]]:
    """Return supported files under ``root`` in deterministic order."""

    issues: list[ParseIssue] = []
    if not root.exists():
        return [], [ParseIssue(str(root), "path does not exist")]
    if root.is_file():
        if root.suffix.lower() in SUPPORTED_SUFFIXES:
            return [root], issues
        return [], [ParseIssue(str(root), f"unsupported file suffix {root.suffix!r}")]
    files = sorted(
        (candidate for candidate in root.rglob("*") if candidate.is_file()),
        key=lambda item: item.as_posix(),
    )
    supported = [item for item in files if item.suffix.lower() in SUPPORTED_SUFFIXES]
    if not supported:
        issues.append(ParseIssue(str(root), "no supported certificate, key or TLS files found"))
    return supported, issues


def parse_file(path: Path) -> tuple[list[Asset], list[ParseIssue]]:
    """Parse a single file into zero or more assets."""

    suffix = path.suffix.lower()
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return [], [ParseIssue(str(path), f"cannot read file: {exc.strerror or exc}")]
    if suffix in CONFIG_SUFFIXES:
        return _parse_tls_config(path, raw)
    assets, issues = _parse_pem(path, raw)
    if assets or issues:
        return assets, issues
    asset, der_issue = _parse_der(path, raw)
    if asset is not None:
        return [asset], []
    if der_issue is not None:
        issues.append(der_issue)
    return [], issues


def _parse_pem(path: Path, raw: bytes) -> tuple[list[Asset], list[ParseIssue]]:
    assets: list[Asset] = []
    issues: list[ParseIssue] = []
    for index, match in enumerate(_PEM_BLOCK.finditer(raw), start=1):
        label = match.group(1).decode("ascii", "replace").strip().upper()
        block = match.group(0)
        line = raw[: match.start()].count(b"\n") + 1
        try:
            asset = _parse_pem_block(path, block, label, index)
        except TypeError:
            issues.append(
                ParseIssue(
                    str(path),
                    f"line {line}: encrypted {label.lower()} was not inspected (no passphrase)",
                )
            )
            continue
        except ValueError as exc:
            issues.append(ParseIssue(str(path), f"line {line}: cannot parse {label}: {exc}"))
            continue
        if asset is not None:
            assets.append(_with_line(asset, line))
    if not assets and not issues and b"-----BEGIN" in raw:
        issues.append(
            ParseIssue(str(path), "PEM markers found but no supported block could be parsed")
        )
    return assets, issues


def _parse_pem_block(path: Path, block: bytes, label: str, index: int) -> Asset | None:
    if "REQUEST" in label:
        csr = x509.load_pem_x509_csr(block)
        return _csr_asset(path, csr, index)
    if "PRIVATE KEY" in label:
        key = serialization.load_pem_private_key(block, password=None)
        return _key_asset(path, key, index)
    if "CERTIFICATE" in label:
        cert = x509.load_pem_x509_certificate(block)
        return _cert_asset(path, cert, index)
    return None


def _parse_der(path: Path, raw: bytes) -> tuple[Asset | None, ParseIssue | None]:
    try:
        cert = x509.load_der_x509_certificate(raw)
        return _with_line(_cert_asset(path, cert, 1), 1), None
    except ValueError:
        pass
    try:
        csr = x509.load_der_x509_csr(raw)
        return _with_line(_csr_asset(path, csr, 1), 1), None
    except ValueError:
        pass
    try:
        key = serialization.load_der_private_key(raw, password=None)
        return _with_line(_key_asset(path, key, 1), 1), None
    except (ValueError, TypeError):
        return None, ParseIssue(
            str(path), "unrecognised DER payload (not a certificate, CSR or key)"
        )


def _common_name(name: x509.Name) -> str:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if values:
        return values[0].value
    return name.rfc4514_string()


def _cert_asset(path: Path, cert: x509.Certificate, index: int) -> Asset:
    algorithms = [_classify_public_key(cert.public_key(), "subject_public_key")]
    algorithms.append(_signature_algorithm(cert))
    not_before = _utc(cert, "not_valid_before_utc", "not_valid_before")
    not_after = _utc(cert, "not_valid_after_utc", "not_valid_after")
    subject = _common_name(cert.subject)
    return Asset(
        kind=AssetKind.CERTIFICATE,
        path=path.as_posix(),
        identifier=f"{subject}#{index}",
        algorithms=tuple(alg for alg in algorithms if alg is not None),
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=not_before,
        not_after=not_after,
        extras=(("serial", format(cert.serial_number, "x")),),
    )


def _csr_asset(path: Path, csr: x509.CertificateSigningRequest, index: int) -> Asset:
    algorithms = [_classify_public_key(csr.public_key(), "subject_public_key")]
    algorithms.append(_signature_algorithm(csr))
    subject = _common_name(csr.subject)
    return Asset(
        kind=AssetKind.CSR,
        path=path.as_posix(),
        identifier=f"{subject}#{index}",
        algorithms=tuple(alg for alg in algorithms if alg is not None),
        subject=csr.subject.rfc4514_string(),
    )


def _key_asset(path: Path, key: object, index: int) -> Asset:
    derive_public_key = getattr(key, "public_key", None)
    if derive_public_key is None:
        raise ValueError("unsupported private key type")
    public_key = derive_public_key()
    algorithm = _classify_public_key(public_key, "private_key")
    return Asset(
        kind=AssetKind.PRIVATE_KEY,
        path=path.as_posix(),
        identifier=f"{path.stem}#{index}",
        algorithms=(algorithm,),
        extras=(("key_format", type(key).__name__),),
    )


def _classify_public_key(public_key: object, field: str) -> Algorithm:
    if isinstance(public_key, rsa.RSAPublicKey):
        return classify_algorithm(
            f"rsa-{public_key.key_size}",
            key_bits=public_key.key_size,
            category=Category.SIGNATURE,
            field=field,
        )
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return classify_algorithm(
            public_key.curve.name,
            key_bits=public_key.curve.key_size,
            category=Category.SIGNATURE,
            field=field,
        )
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return classify_algorithm("ed25519", category=Category.SIGNATURE, field=field)
    if isinstance(public_key, ed448.Ed448PublicKey):
        return classify_algorithm("ed448", category=Category.SIGNATURE, field=field)
    if isinstance(public_key, dsa.DSAPublicKey):
        return classify_algorithm(
            f"dsa-{public_key.key_size}",
            key_bits=public_key.key_size,
            category=Category.SIGNATURE,
            field=field,
        )
    return classify_algorithm(type(public_key).__name__, category=Category.SIGNATURE, field=field)


def _signature_algorithm(cert_or_csr: object) -> Algorithm | None:
    """Classify only the hash component of a signature.

    The signing key is already covered by the subject-public-key observation,
    so returning a second public-key algorithm here would double-count the
    quantum risk. EdDSA has no separate hash and returns ``None``.
    """

    hash_algorithm = getattr(cert_or_csr, "signature_hash_algorithm", None)
    if hash_algorithm is not None:
        return classify_signature_hash(hash_algorithm.name)
    return None


def _utc(obj: object, preferred: str, fallback: str) -> str:
    value = getattr(obj, preferred, None)
    if value is None:
        value = getattr(obj, fallback)
        if getattr(value, "tzinfo", None) is None:
            value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _parse_tls_config(path: Path, raw: bytes) -> tuple[list[Asset], list[ParseIssue]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [], [ParseIssue(str(path), "TLS config is not valid UTF-8")]
    protocols = _directive_values(_PROTO_DIRECTIVE, text)
    min_version = _MIN_VERSION.findall(text)
    protocols.extend(min_version)
    ciphers = _directive_values(_CIPHER_DIRECTIVE, text)
    curves = _directive_values(_CURVE_DIRECTIVE, text)
    legacy = sorted(set(match.group(1) for match in _LEGACY_PROTOCOL_TOKEN.finditer(text)))
    if not protocols and not ciphers and not curves and not legacy:
        return [], [ParseIssue(str(path), "no recognised TLS directives found")]
    pq_tokens = sorted(
        set(
            re.findall(
                r"(?:ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs)",
                text,
                re.I,
            )
        )
    )
    line = (
        _first_match_line(_PROTO_DIRECTIVE, text)
        or _first_match_line(_CIPHER_DIRECTIVE, text)
        or 1
    )
    extras: list[tuple[str, str]] = [
        ("line", str(line)),
        ("protocols", ",".join(dict.fromkeys(protocols))),
        ("ciphers", ":".join(ciphers)),
        ("curves", ",".join(curves)),
        ("legacy_tokens", ",".join(legacy)),
        ("pq_tokens", ",".join(pq_tokens)),
    ]
    asset = Asset(
        kind=AssetKind.TLS_CONFIG,
        path=path.as_posix(),
        identifier=path.name,
        extras=tuple(extras),
    )
    return [asset], []


def _directive_values(pattern: re.Pattern[str], text: str) -> list[str]:
    values: list[str] = []
    for match in pattern.finditer(text):
        for token in re.split(r"[\s:]+", match.group(1).strip()):
            if token:
                values.append(token)
    return values


def _first_match_line(pattern: re.Pattern[str], text: str) -> int:
    match = pattern.search(text)
    if match is None:
        return 0
    return text[: match.start()].count("\n") + 1


def _with_line(asset: Asset, line: int) -> Asset:
    if asset.get_extra("line"):
        return asset
    return replace(asset, extras=(*asset.extras, ("line", str(line))))
