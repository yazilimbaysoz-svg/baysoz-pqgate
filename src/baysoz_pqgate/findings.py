# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic, evidence-backed finding evaluation."""

from __future__ import annotations

import re
from datetime import date

from .model import (
    Algorithm,
    Asset,
    AssetKind,
    Category,
    Finding,
    ParseIssue,
    QuantumStatus,
    Rule,
    Severity,
)
from .policy import Schedule, deadline_text, resolve_schedule, severity_for

RULES: tuple[Rule, ...] = (
    Rule(
        "PQG001",
        "Quantum-vulnerable public-key cryptography",
        Severity.HIGH,
        "pqc",
        "RSA, DSA, Diffie-Hellman and elliptic-curve algorithms are broken by Shor's algorithm.",
        "Inventory the asset, then migrate to ML-KEM for key agreement and "
        "ML-DSA/SLH-DSA for signatures.",
    ),
    Rule(
        "PQG002",
        "Undersized classical key",
        Severity.HIGH,
        "classical",
        "The observed classical key size is below the minimum accepted by modern policy.",
        "Rotate to RSA >= 3072 bits or an approved post-quantum algorithm.",
    ),
    Rule(
        "PQG003",
        "Broken signature hash",
        Severity.HIGH,
        "classical",
        "MD5 or SHA-1 is used in a signature and is broken by classical cryptanalysis.",
        "Re-issue signatures with SHA-256 or stronger, then plan a post-quantum migration.",
    ),
    Rule(
        "PQG004",
        "Legacy TLS protocol enabled",
        Severity.HIGH,
        "tls",
        "SSLv2, SSLv3, TLS 1.0 or TLS 1.1 are deprecated and unsafe.",
        "Require TLS 1.2+ immediately and enable TLS 1.3 with hybrid post-quantum key exchange.",
    ),
    Rule(
        "PQG005",
        "Static RSA key exchange",
        Severity.HIGH,
        "tls",
        "Static RSA key transport has no forward secrecy and is quantum-vulnerable.",
        "Remove non-ECDHE/non-DHE cipher suites and prefer TLS 1.3 hybrid groups.",
    ),
    Rule(
        "PQG006",
        "No post-quantum key agreement configured",
        Severity.HIGH,
        "pqc",
        "The policy requires post-quantum key establishment but the file configures none.",
        "Add a hybrid group such as X25519MLKEM768 (or X25519Kyber768) alongside classical groups.",
    ),
    Rule(
        "PQG007",
        "Broken or export-grade cipher suite",
        Severity.CRITICAL,
        "classical",
        "The cipher suite is broken (RC4, 3DES, DES, NULL or export grade).",
        "Remove the cipher suite and restrict the server to AEAD suites.",
    ),
    Rule(
        "PQG009",
        "CBOM minimum-element violation",
        Severity.MEDIUM,
        "cbom",
        "A CycloneDX cryptographic bill of materials is missing a required element.",
        "Regenerate the CBOM with pqgate inventory or complete the missing fields.",
    ),
    Rule(
        "PQG011",
        "Certificate outlives migration deadline",
        Severity.HIGH,
        "pqc",
        "The certificate validity extends beyond the policy deadline for its algorithm.",
        "Shorten validity or re-issue with an approved post-quantum signature before renewal.",
    ),
    Rule(
        "PQG012",
        "Unparseable cryptographic input",
        Severity.LOW,
        "parsing",
        "A supported file could not be parsed completely, so its contents are unknown.",
        "Inspect the file manually and convert it to PEM or DER if it contains "
        "cryptographic material.",
    ),
    Rule(
        "PQG013",
        "Encrypted key not inspected",
        Severity.LOW,
        "parsing",
        "An encrypted private key was skipped because no passphrase was supplied.",
        "Provide a decrypted copy in a secure environment or accept the inventory "
        "blind spot explicitly.",
    ),
    Rule(
        "PQG014",
        "Unrecognised algorithm",
        Severity.LOW,
        "pqc",
        "The algorithm is not present in the deterministic knowledge base.",
        "Extend the classifier or confirm the algorithm classification manually.",
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def evaluate_assets(
    assets: tuple[Asset, ...],
    issues: tuple[ParseIssue, ...],
    profile: str,
    as_of: date,
) -> tuple[Finding, ...]:
    """Evaluate every asset and parse issue into findings (pre-waiver)."""

    findings: list[Finding] = []
    for asset in assets:
        findings.extend(_asset_findings(asset, profile, as_of))
    for issue in issues:
        findings.append(_issue_finding(issue))
    return _deduplicate(findings)


def _asset_findings(asset: Asset, profile: str, as_of: date) -> list[Finding]:
    findings: list[Finding] = []
    for algorithm in asset.algorithms:
        if algorithm.quantum is QuantumStatus.SHOR_VULNERABLE:
            schedule = resolve_schedule(profile, algorithm.category)
            severity = severity_for(schedule, as_of)
            findings.append(
                _make(
                    "PQG001",
                    asset,
                    severity,
                    f"{asset.kind.value} uses quantum-vulnerable {algorithm.name}; "
                    f"policy deadline {deadline_text(schedule)}",
                    algorithm,
                    schedule,
                )
            )
            if _is_undersized(algorithm.family, algorithm.key_bits):
                findings.append(
                    _make(
                        "PQG002",
                        asset,
                        Severity.HIGH,
                        f"{algorithm.name} key size {algorithm.key_bits} is below the "
                        "2048-bit minimum",
                        algorithm,
                        schedule,
                    )
                )
        elif algorithm.quantum is QuantumStatus.CLASSICALLY_BROKEN:
            rule_id = "PQG003" if algorithm.category is Category.HASH else "PQG007"
            severity = Severity.HIGH if rule_id == "PQG003" else Severity.CRITICAL
            findings.append(
                _make(
                    rule_id,
                    asset,
                    severity,
                    f"{algorithm.name} is broken by classical cryptanalysis",
                    algorithm,
                    None,
                )
            )
        elif algorithm.quantum is QuantumStatus.UNKNOWN:
            findings.append(
                _make(
                    "PQG014",
                    asset,
                    Severity.LOW,
                    f"algorithm {algorithm.name!r} is not recognised by the classifier",
                    algorithm,
                    None,
                )
            )
    findings.extend(_certificate_lifetime_findings(asset, profile, as_of))
    if asset.kind is AssetKind.TLS_CONFIG:
        findings.extend(_tls_findings(asset, profile, as_of))
    return findings


def _certificate_lifetime_findings(asset: Asset, profile: str, as_of: date) -> list[Finding]:
    if asset.kind is not AssetKind.CERTIFICATE or not asset.not_after:
        return []
    not_after = _date_prefix(asset.not_after)
    if not_after is None:
        return []
    findings: list[Finding] = []
    for algorithm in asset.algorithms:
        if algorithm.quantum is not QuantumStatus.SHOR_VULNERABLE:
            continue
        schedule = resolve_schedule(profile, algorithm.category)
        if as_of < schedule.disallow < not_after:
            findings.append(
                _make(
                    "PQG011",
                    asset,
                    Severity.HIGH,
                    f"certificate valid until {not_after.isoformat()} outlives the "
                    f"{schedule.disallow.isoformat()} ban on {algorithm.name}",
                    algorithm,
                    schedule,
                )
            )
    return findings


def _tls_findings(asset: Asset, profile: str, as_of: date) -> list[Finding]:
    findings: list[Finding] = []
    protocol_tokens = _split_tokens(asset.get_extra("protocols")) + _split_tokens(
        asset.get_extra("legacy_tokens")
    )
    for token in sorted(set(protocol_tokens)):
        if _is_legacy_protocol(token):
            findings.append(
                _make(
                    "PQG004",
                    asset,
                    Severity.HIGH,
                    f"legacy protocol {token} is enabled",
                    None,
                    None,
                    witness=(("protocol", token),),
                )
            )
    for cipher in _split_ciphers(asset.get_extra("ciphers")):
        upper = cipher.upper()
        if _is_broken_cipher(upper):
            findings.append(
                _make(
                    "PQG007",
                    asset,
                    Severity.CRITICAL,
                    f"broken cipher suite {cipher} is offered",
                    None,
                    None,
                    witness=(("cipher", cipher),),
                )
            )
        elif _is_static_rsa(upper):
            findings.append(
                _make(
                    "PQG005",
                    asset,
                    Severity.HIGH,
                    f"static RSA cipher suite {cipher} has no forward secrecy",
                    None,
                    None,
                    witness=(("cipher", cipher),),
                )
            )
    schedule = resolve_schedule(profile, Category.KEY_AGREEMENT)
    if as_of >= schedule.require_pqc and not asset.get_extra("pq_tokens"):
        findings.append(
            _make(
                "PQG006",
                asset,
                severity_for(schedule, as_of),
                "no post-quantum or hybrid key agreement is configured",
                None,
                schedule,
                witness=(
                    ("curves", asset.get_extra("curves") or "<none>"),
                    ("required_by", schedule.require_pqc.isoformat()),
                ),
            )
        )
    return findings


def _make(
    rule_id: str,
    asset: Asset,
    severity: Severity,
    message: str,
    algorithm: Algorithm | None,
    schedule: Schedule | None,
    *,
    witness: tuple[tuple[str, str], ...] = (),
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    evidence: list[tuple[str, str]] = [("asset", asset.identifier)]
    if algorithm is not None:
        evidence.append(("algorithm", algorithm.name))
        if algorithm.key_bits is not None:
            evidence.append(("key_bits", str(algorithm.key_bits)))
    if schedule is not None:
        evidence.append(("deprecate", schedule.deprecate.isoformat()))
        evidence.append(("disallow", schedule.disallow.isoformat()))
    evidence.extend(witness)
    return Finding(
        rule_id=rule_id,
        title=rule.title,
        severity=severity,
        path=asset.path,
        message=message,
        line=_asset_line(asset),
        witness=tuple(evidence),
        remediation=rule.remediation,
    )


def _issue_finding(issue: ParseIssue) -> Finding:
    rule_id = "PQG013" if "encrypted" in issue.message.lower() else "PQG012"
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        title=rule.title,
        severity=rule.default_severity,
        path=issue.path,
        message=issue.message,
        line=1,
        witness=(("issue", issue.message),),
        remediation=rule.remediation,
    )


def _asset_line(asset: Asset) -> int:
    raw = asset.get_extra("line")
    try:
        return max(int(raw), 1)
    except (TypeError, ValueError):
        return 1


def _is_undersized(family: str, key_bits: int | None) -> bool:
    if key_bits is None:
        return False
    if family == "rsa":
        return key_bits < 2048
    if family == "ecdsa":
        return key_bits < 256
    if family == "dsa":
        return key_bits < 2048
    return False


def _is_legacy_protocol(token: str) -> bool:
    return token.strip().lower() in {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}


def _is_broken_cipher(upper: str) -> bool:
    return any(
        marker in upper
        for marker in ("RC4", "3DES", "DES-CBC", "DES-EDE", "_DES_", "NULL", "EXPORT")
    )


def _is_static_rsa(upper: str) -> bool:
    if upper.startswith("TLS_") or "PSK" in upper:
        return False
    if "ECDHE" in upper or "DHE" in upper:
        return False
    return upper.startswith(("AES", "CAMELLIA", "ARIA", "SEED")) or "RSA" in upper


def _split_tokens(value: str) -> list[str]:
    return [token for token in re.split(r"[\s,]+", value) if token]


def _split_ciphers(value: str) -> list[str]:
    return [cipher for cipher in value.split(":") if cipher]


def _date_prefix(value: str) -> date | None:
    try:
        return date.fromisoformat(value[:10])
    except (TypeError, ValueError):
        return None


def _deduplicate(findings: list[Finding]) -> tuple[Finding, ...]:
    seen: set[str] = set()
    unique: list[Finding] = []
    ordered = sorted(
        findings, key=lambda item: (item.path, item.rule_id, item.fingerprint_key)
    )
    for finding in ordered:
        if finding.fingerprint_key in seen:
            continue
        seen.add(finding.fingerprint_key)
        unique.append(finding)
    return tuple(unique)
