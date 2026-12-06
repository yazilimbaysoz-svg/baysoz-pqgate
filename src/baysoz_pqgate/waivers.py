# Baysöz Labs <baysozlabs@proton.me>
"""Expiring waiver support for accepted migration risk.

Waivers are deliberately time-boxed. An expired waiver never suppresses a
finding; instead it produces its own finding so that stale exceptions cannot
hide in a repository indefinitely.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from .model import Finding, Severity

_RULE_PATTERN = "PQG"


@dataclass(frozen=True, slots=True)
class Waiver:
    rule_id: str
    path: str
    reason: str
    expires: date
    owner: str = ""


def load_waivers(path: Path | None) -> tuple[Waiver, ...]:
    """Load and validate an expiring-waiver file."""

    if path is None:
        return ()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read waivers: {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"waivers file is not valid JSON: {exc.msg}") from exc
    if not isinstance(payload, list):
        raise ValueError("waivers file must contain a JSON array")
    waivers: list[Waiver] = []
    for index, entry in enumerate(payload):
        waivers.append(_parse_entry(index, entry))
    return tuple(waivers)


def _parse_entry(index: int, entry: object) -> Waiver:
    if not isinstance(entry, dict):
        raise ValueError(f"waiver #{index} must be a JSON object")
    required = ("rule_id", "path", "reason", "expires")
    missing = [key for key in required if key not in entry]
    if missing:
        raise ValueError(f"waiver #{index} missing keys: {', '.join(missing)}")
    rule_id = entry["rule_id"]
    waiver_path = entry["path"]
    reason = entry["reason"]
    expires_raw = entry["expires"]
    for key, value in (("rule_id", rule_id), ("path", waiver_path), ("reason", reason)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"waiver #{index} field {key!r} must be a non-empty string")
    if rule_id != "*" and not (rule_id.startswith(_RULE_PATTERN) and rule_id[3:].isdigit()):
        raise ValueError(f"waiver #{index} has invalid rule_id {rule_id!r}")
    if not isinstance(expires_raw, str):
        raise ValueError(f"waiver #{index} field 'expires' must be a YYYY-MM-DD string")
    try:
        expires = date.fromisoformat(expires_raw)
    except ValueError as exc:
        raise ValueError(f"waiver #{index} has invalid expires date {expires_raw!r}") from exc
    owner = entry.get("owner", "")
    if owner and not isinstance(owner, str):
        raise ValueError(f"waiver #{index} field 'owner' must be a string")
    return Waiver(
        rule_id=rule_id,
        path=waiver_path,
        reason=reason.strip(),
        expires=expires,
        owner=owner,
    )


def apply_waivers(
    findings: tuple[Finding, ...],
    waivers: tuple[Waiver, ...],
    as_of: date,
) -> tuple[tuple[Finding, ...], tuple[Finding, ...]]:
    """Return (remaining findings, expired-waiver findings)."""

    active: list[Waiver] = []
    expired_findings: list[Finding] = []
    for waiver in waivers:
        if waiver.expires < as_of:
            expired_findings.append(_expired_finding(waiver))
        else:
            active.append(waiver)
    remaining: list[Finding] = []
    for finding in findings:
        if any(_matches(waiver, finding) for waiver in active):
            continue
        remaining.append(finding)
    return tuple(remaining), tuple(expired_findings)


def _matches(waiver: Waiver, finding: Finding) -> bool:
    if waiver.rule_id != "*" and waiver.rule_id != finding.rule_id:
        return False
    candidate = finding.path
    basename = Path(candidate).name
    return fnmatch.fnmatch(candidate, waiver.path) or fnmatch.fnmatch(basename, waiver.path)


def _expired_finding(waiver: Waiver) -> Finding:
    return Finding(
        rule_id="PQG010",
        title="Expired migration waiver",
        severity=Severity.MEDIUM,
        path=waiver.path,
        message=(
            f"waiver for {waiver.rule_id} on {waiver.path!r} expired on "
            f"{waiver.expires.isoformat()}; renew or remediate"
        ),
        witness=(
            ("rule_id", waiver.rule_id),
            ("path", waiver.path),
            ("expired", waiver.expires.isoformat()),
            ("reason", waiver.reason),
        ),
        remediation="Renew the waiver with a new expiry date, or fix the underlying finding.",
    )
