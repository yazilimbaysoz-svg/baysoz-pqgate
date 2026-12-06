# Baysöz Labs <baysozlabs@proton.me>
"""Scan orchestration and CI gate decision."""

from __future__ import annotations

from pathlib import Path

from .findings import evaluate_assets
from .model import Asset, Finding, ScanResult, Severity
from .parsing import discover, parse_file
from .policy import DEFAULT_PROFILE, normalise_profile, parse_as_of
from .waivers import apply_waivers, load_waivers

THRESHOLDS: dict[str, Severity | None] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "none": None,
}
DEFAULT_FAIL_ON = "high"


def normalise_threshold(name: str) -> str:
    key = name.strip().lower()
    if key not in THRESHOLDS:
        allowed = ", ".join(THRESHOLDS)
        raise ValueError(f"unknown failure threshold {name!r}; expected one of: {allowed}")
    return key


def run_scan(
    root: Path,
    *,
    policy: str = DEFAULT_PROFILE,
    as_of: str | None = None,
    waivers_path: Path | None = None,
) -> ScanResult:
    """Discover, parse and evaluate a single scan target."""

    as_of_date = parse_as_of(as_of)
    profile = normalise_profile(policy)
    waivers = load_waivers(waivers_path)
    files, discover_issues = discover(root)
    assets: list[Asset] = []
    issues = list(discover_issues)
    for path in files:
        parsed, parse_issues = parse_file(path)
        assets.extend(parsed)
        issues.extend(parse_issues)
    pre_waiver = evaluate_assets(tuple(assets), tuple(issues), profile, as_of_date)
    remaining, expired = apply_waivers(pre_waiver, waivers, as_of_date)
    findings = _sort_findings((*remaining, *expired))
    sorted_assets = tuple(
        sorted(assets, key=lambda item: (item.path, item.kind.value, item.identifier))
    )
    return ScanResult(
        root=str(root),
        assets=sorted_assets,
        findings=findings,
        issues=tuple(sorted(issues, key=lambda item: (item.path, item.message))),
        files_seen=len(files),
        policy=profile,
        as_of=as_of_date.isoformat(),
    )


def should_fail(findings: tuple[Finding, ...], fail_on: str) -> bool:
    threshold = THRESHOLDS[normalise_threshold(fail_on)]
    if threshold is None:
        return False
    return any(finding.severity.weight >= threshold.weight for finding in findings)


def _sort_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    return tuple(
        sorted(
            findings,
            key=lambda item: (
                item.path,
                _severity_rank(item.severity),
                item.rule_id,
                item.fingerprint_key,
            ),
        )
    )


def _severity_rank(severity: Severity) -> int:
    return -severity.weight

