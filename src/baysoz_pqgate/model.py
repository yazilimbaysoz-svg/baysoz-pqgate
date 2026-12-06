# Baysöz Labs <baysozlabs@proton.me>
"""Typed data model shared by the pqgate engine.

All values here are immutable so that scan results can be hashed, compared and
rendered deterministically. The model carries *evidence* (observed algorithm,
key size, source field) rather than free-form prose so that every finding is
traceable to a concrete input.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class AssetKind(StrEnum):
    """Broad category of a discovered cryptographic asset."""

    CERTIFICATE = "certificate"
    PRIVATE_KEY = "private-key"
    CSR = "csr"
    TLS_CONFIG = "tls-config"


class Category(StrEnum):
    """Cryptographic purpose used to select a migration schedule."""

    SIGNATURE = "signature"
    KEY_AGREEMENT = "key-agreement"
    KEY_TRANSPORT = "key-transport"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    KEM = "kem"


class QuantumStatus(StrEnum):
    """Quantum-resistance classification for an algorithm."""

    SHOR_VULNERABLE = "shor-vulnerable"
    GROVER_WEAKENED = "grover-weakened"
    CLASSICALLY_BROKEN = "classically-broken"
    PQC_SAFE = "pqc-safe"
    HYBRID = "hybrid"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    """Finding severity, ordered from most to least urgent."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return _SEVERITY_WEIGHT[self]

    @classmethod
    def from_name(cls, name: str) -> Severity:
        try:
            return cls(name.strip().lower())
        except ValueError as exc:
            raise ValueError(f"unknown severity: {name!r}") from exc


_SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True, slots=True)
class Algorithm:
    """A single algorithm observation extracted from an asset."""

    name: str
    family: str
    category: Category
    quantum: QuantumStatus
    key_bits: int | None = None
    classical_bits: int | None = None
    field: str = "algorithm"
    note: str = ""

    @property
    def is_vulnerable(self) -> bool:
        return self.quantum in {
            QuantumStatus.SHOR_VULNERABLE,
            QuantumStatus.CLASSICALLY_BROKEN,
        }


@dataclass(frozen=True, slots=True)
class Asset:
    """A parsed cryptographic asset plus the algorithms it exposes."""

    kind: AssetKind
    path: str
    identifier: str
    algorithms: tuple[Algorithm, ...] = ()
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    extras: tuple[tuple[str, str], ...] = ()

    def get_extra(self, key: str) -> str:
        for item_key, item_value in self.extras:
            if item_key == key:
                return item_value
        return ""


@dataclass(frozen=True, slots=True)
class Rule:
    """Static metadata for a detection rule."""

    id: str
    title: str
    default_severity: Severity
    category: str
    description: str
    remediation: str


@dataclass(frozen=True, slots=True)
class Finding:
    """A deterministic, evidence-backed policy finding."""

    rule_id: str
    title: str
    severity: Severity
    path: str
    message: str
    line: int = 1
    witness: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    remediation: str = ""

    def witness_dict(self) -> dict[str, str]:
        return dict(self.witness)

    @property
    def fingerprint_key(self) -> str:
        witness = "|".join(f"{key}={value}" for key, value in self.witness)
        return f"{self.rule_id}|{self.path}|{self.line}|{witness}"


@dataclass(frozen=True, slots=True)
class ParseIssue:
    """A non-fatal problem encountered while reading an input."""

    path: str
    message: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Aggregate output of a scan."""

    root: str
    assets: tuple[Asset, ...]
    findings: tuple[Finding, ...]
    issues: tuple[ParseIssue, ...]
    files_seen: int
    policy: str
    as_of: str

    def counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def max_severity(self) -> Severity | None:
        severity: Severity | None = None
        for finding in self.findings:
            if severity is None or finding.severity.weight > severity.weight:
                severity = finding.severity
        return severity
