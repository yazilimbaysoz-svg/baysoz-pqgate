# Baysöz Labs <baysozlabs@proton.me>
"""Time-aware migration policy profiles.

Deadlines are data, not prose. Every profile resolves each cryptographic
purpose to a concrete schedule so that severity is a pure function of the
selected profile, the observed category and the ``--as-of`` date.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone

from .model import Category, Severity

FAR_FUTURE = date(9999, 12, 31)


@dataclass(frozen=True, slots=True)
class Schedule:
    """Migration milestones for one cryptographic purpose."""

    profile: str
    category: Category
    deprecate: date
    disallow: date
    require_pqc: date

    def deadline(self) -> date:
        return min(self.disallow, self.require_pqc)


_NIST = "nist-ir-8547"
_CNSA = "cnsa-2.0"
_INVENTORY = "inventory"

_PROFILE_ALIASES = {
    "nist": _NIST,
    "nist-ir-8547": _NIST,
    "cnsa": _CNSA,
    "cnsa-2.0": _CNSA,
    "cnsa2": _CNSA,
    "inventory": _INVENTORY,
    "observe": _INVENTORY,
}

PROFILE_NAMES: tuple[str, ...] = (_NIST, _CNSA, _INVENTORY)
DEFAULT_PROFILE = _NIST


def normalise_profile(name: str) -> str:
    key = name.strip().lower()
    if key not in _PROFILE_ALIASES:
        allowed = ", ".join(PROFILE_NAMES)
        raise ValueError(f"unknown policy profile {name!r}; expected one of: {allowed}")
    return _PROFILE_ALIASES[key]


def resolve_schedule(profile: str, category: Category) -> Schedule:
    """Return the migration schedule for ``category`` under ``profile``."""

    profile = normalise_profile(profile)
    if profile == _INVENTORY:
        return Schedule(profile, category, FAR_FUTURE, FAR_FUTURE, FAR_FUTURE)
    if profile == _NIST:
        if category in {Category.SIGNATURE, Category.KEY_AGREEMENT, Category.KEY_TRANSPORT}:
            return Schedule(
                profile,
                category,
                date(2030, 12, 31),
                date(2035, 12, 31),
                date(2030, 12, 31),
            )
        return Schedule(profile, category, FAR_FUTURE, FAR_FUTURE, FAR_FUTURE)
    if category is Category.SIGNATURE:
        return Schedule(
            profile,
            category,
            date(2030, 12, 31),
            date(2035, 12, 31),
            date(2030, 12, 31),
        )
    if category in {Category.KEY_AGREEMENT, Category.KEY_TRANSPORT, Category.KEM}:
        return Schedule(
            profile,
            category,
            date(2033, 12, 31),
            date(2035, 12, 31),
            date(2033, 12, 31),
        )
    return Schedule(profile, category, FAR_FUTURE, FAR_FUTURE, FAR_FUTURE)


def severity_for(schedule: Schedule, as_of: date) -> Severity:
    """Derive severity from how far ``as_of`` has progressed past milestones."""

    if as_of >= schedule.disallow:
        return Severity.CRITICAL
    if as_of >= schedule.deprecate or as_of >= schedule.require_pqc:
        return Severity.HIGH
    return Severity.MEDIUM


def parse_as_of(value: str | None) -> date:
    """Parse a ``YYYY-MM-DD`` date, defaulting to the current UTC day."""

    if value is None:
        return datetime.now(tz=timezone.utc).date()
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"--as-of must be YYYY-MM-DD, got {value!r}") from exc


def deadline_text(schedule: Schedule) -> str:
    return schedule.deadline().isoformat()
