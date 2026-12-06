# Baysöz Labs <baysozlabs@proton.me>
"""Policy schedule and severity calculation tests."""

from __future__ import annotations

from datetime import date, datetime, timezone

import pytest

from baysoz_pqgate.model import Category, Severity
from baysoz_pqgate.policy import (
    DEFAULT_PROFILE,
    normalise_profile,
    parse_as_of,
    resolve_schedule,
    severity_for,
)


def test_default_profile_is_nist() -> None:
    assert DEFAULT_PROFILE == "nist-ir-8547"


@pytest.mark.parametrize(
    ("alias", "expected"),
    [
        ("nist", "nist-ir-8547"),
        ("NIST-IR-8547", "nist-ir-8547"),
        ("cnsa", "cnsa-2.0"),
        ("cnsa2", "cnsa-2.0"),
        ("inventory", "inventory"),
    ],
)
def test_profile_aliases(alias: str, expected: str) -> None:
    assert normalise_profile(alias) == expected


def test_unknown_profile_rejected() -> None:
    with pytest.raises(ValueError, match="unknown policy profile"):
        normalise_profile("made-up")


def test_nist_signature_schedule() -> None:
    schedule = resolve_schedule("nist-ir-8547", Category.SIGNATURE)
    assert schedule.deprecate == date(2030, 12, 31)
    assert schedule.disallow == date(2035, 12, 31)


def test_cnsa_key_agreement_schedule_is_earlier() -> None:
    signature = resolve_schedule("cnsa-2.0", Category.SIGNATURE)
    agreement = resolve_schedule("cnsa-2.0", Category.KEY_AGREEMENT)
    assert signature.require_pqc == date(2030, 12, 31)
    assert agreement.require_pqc == date(2033, 12, 31)


def test_inventory_profile_never_escalates() -> None:
    schedule = resolve_schedule("inventory", Category.SIGNATURE)
    assert severity_for(schedule, date(2100, 1, 1)) is Severity.MEDIUM


@pytest.mark.parametrize(
    ("as_of", "expected"),
    [
        (date(2026, 1, 1), Severity.MEDIUM),
        (date(2030, 12, 31), Severity.HIGH),
        (date(2035, 12, 31), Severity.CRITICAL),
    ],
)
def test_severity_escalation(as_of: date, expected: Severity) -> None:
    schedule = resolve_schedule("nist-ir-8547", Category.SIGNATURE)
    assert severity_for(schedule, as_of) is expected


def test_parse_as_of() -> None:
    assert parse_as_of("2026-06-01") == date(2026, 6, 1)


def test_parse_as_of_defaults_to_today() -> None:
    assert parse_as_of(None) == datetime.now(tz=timezone.utc).date()


def test_parse_as_of_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        parse_as_of("01/06/2026")
