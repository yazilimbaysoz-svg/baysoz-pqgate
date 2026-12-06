"""Command line interface for baysoz-pqgate.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import ATTRIBUTION, PROJECT_URL, __version__
from .cbom import build_cbom, validate_cbom
from .classify import classify_algorithm, nist_quantum_level
from .model import Category, Finding
from .report import render_json, render_text
from .sarif import build_sarif
from .scan import DEFAULT_FAIL_ON, normalise_threshold, run_scan, should_fail
from .policy import DEFAULT_PROFILE, PROFILE_NAMES

_VERSION = f"baysoz-pqgate {__version__} — Baysöz Labs <baysozlabs@proton.me>"
_EPILOG = (
    "Baysöz Labs <baysozlabs@proton.me>\n"
    f"{PROJECT_URL}\n"
    "Offline, deterministic post-quantum cryptographic inventory and migration gate."
)
_CATEGORIES = [category.value for category in Category]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqgate",
        description=(
            "baysoz-pqgate 1.0.0 — offline post-quantum cryptographic inventory, "
            "CycloneDX CBOM generation and SARIF migration gate by Baysöz Labs."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=_VERSION)
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="scan files for quantum-vulnerable cryptography",
        description="Scan certificates, keys, CSRs and TLS configs and gate on policy.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_common(scan)
    scan.add_argument("path", type=Path, help="file or directory to scan")
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default=DEFAULT_FAIL_ON,
        help=f"minimum severity that fails the gate (default: {DEFAULT_FAIL_ON})",
    )
    scan.add_argument("--output", type=Path, help="write the report to a file instead of stdout")
    scan.set_defaults(handler=_handle_scan)

    inventory = subparsers.add_parser(
        "inventory",
        help="emit a CycloneDX 1.6 CBOM",
        description="Generate a deterministic CycloneDX 1.6 cryptographic bill of materials.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_common(inventory)
    inventory.add_argument("path", type=Path, help="file or directory to inventory")
    inventory.add_argument(
        "--output",
        type=Path,
        help="write the CBOM to a file instead of stdout",
    )
    inventory.set_defaults(handler=_handle_inventory)

    validate = subparsers.add_parser(
        "validate",
        help="validate a CycloneDX CBOM",
        description="Validate CBOM minimum elements and emit PQG009 findings.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    validate.add_argument("path", type=Path, help="CBOM JSON file to validate")
    validate.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    validate.add_argument("--output", type=Path, help="write findings to a file instead of stdout")
    validate.set_defaults(handler=_handle_validate)

    explain = subparsers.add_parser(
        "explain",
        help="explain how an algorithm is classified",
        description="Show the deterministic quantum classification for one algorithm label.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    explain.add_argument("algorithm", help="algorithm label, e.g. rsa-2048 or x25519mlkem768")
    explain.add_argument(
        "--category",
        choices=_CATEGORIES,
        default=None,
        help="override the cryptographic purpose used for policy lookup",
    )
    explain.add_argument("--format", choices=("text", "json"), default="text")
    explain.set_defaults(handler=_handle_explain)
    return parser


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--policy",
        default=DEFAULT_PROFILE,
        choices=PROFILE_NAMES,
        help=f"migration policy profile (default: {DEFAULT_PROFILE})",
    )
    parser.add_argument(
        "--as-of",
        dest="as_of",
        default=None,
        help="evaluate policy at YYYY-MM-DD (default: today, UTC)",
    )
    parser.add_argument(
        "--waivers",
        type=Path,
        default=None,
        help="JSON file of expiring waivers",
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def run() -> None:
    raise SystemExit(main())


def _handle_scan(args: argparse.Namespace) -> int:
    if not args.path.exists():
        print(f"error: path does not exist: {args.path}", file=sys.stderr)
        return 2
    result = run_scan(
        args.path,
        policy=args.policy,
        as_of=args.as_of,
        waivers_path=args.waivers,
    )
    if args.format == "json":
        content = render_json(result, fail_on=args.fail_on)
    elif args.format == "sarif":
        content = json.dumps(build_sarif(result), indent=2, ensure_ascii=False)
    else:
        content = render_text(result, fail_on=args.fail_on)
    _emit(content, args.output)
    failed = should_fail(result.findings, normalise_threshold(args.fail_on))
    return 1 if failed else 0


def _handle_inventory(args: argparse.Namespace) -> int:
    if not args.path.exists():
        print(f"error: path does not exist: {args.path}", file=sys.stderr)
        return 2
    result = run_scan(args.path, policy=args.policy, as_of=args.as_of)
    payload = build_cbom(result)
    content = json.dumps(payload, indent=2, ensure_ascii=False)
    _emit(content, args.output)
    return 0


def _handle_validate(args: argparse.Namespace) -> int:
    if not args.path.exists():
        print(f"error: path does not exist: {args.path}", file=sys.stderr)
        return 2
    try:
        payload = json.loads(args.path.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"error: cannot read {args.path}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: {args.path} is not valid JSON: {exc.msg}", file=sys.stderr)
        return 2
    findings = validate_cbom(payload, str(args.path))
    if args.format == "json":
        content = json.dumps(
            {
                "tool": {"name": "baysoz-pqgate", "version": __version__, "vendor": "Baysöz Labs"},
                "path": str(args.path),
                "valid": not findings,
                "findings": [_finding_dict(finding) for finding in findings],
            },
            indent=2,
            ensure_ascii=False,
        )
    else:
        content = _render_findings(findings, str(args.path))
    _emit(content, args.output)
    return 1 if findings else 0


def _handle_explain(args: argparse.Namespace) -> int:
    category = Category(args.category) if args.category else None
    algorithm = classify_algorithm(args.algorithm, category=category)
    level = nist_quantum_level(algorithm)
    if args.format == "json":
        content = json.dumps(
            {
                "input": args.algorithm,
                "name": algorithm.name,
                "family": algorithm.family,
                "category": algorithm.category.value,
                "quantum_status": algorithm.quantum.value,
                "key_bits": algorithm.key_bits,
                "classical_bits": algorithm.classical_bits,
                "nist_quantum_security_level": level,
                "note": algorithm.note,
                "attribution": ATTRIBUTION,
            },
            indent=2,
            ensure_ascii=False,
        )
    else:
        content = "\n".join(
            [
                f"baysoz-pqgate {__version__} — Baysöz Labs <baysozlabs@proton.me>",
                f"Algorithm : {algorithm.name}",
                f"Family    : {algorithm.family}",
                f"Category  : {algorithm.category.value}",
                f"Quantum   : {algorithm.quantum.value}",
                f"Key bits  : {algorithm.key_bits if algorithm.key_bits is not None else 'n/a'}",
                f"NIST level: {level}/5",
                f"Note      : {algorithm.note}",
            ]
        )
    print(content)
    return 0


def _emit(content: str, output: Path | None) -> None:
    if output is None:
        print(content)
        return
    output.write_text(content + "\n", encoding="utf-8")
    print(f"wrote report to {output}")


def _render_findings(findings: tuple[Finding, ...], target: str) -> str:
    lines = [
        f"baysoz-pqgate {__version__} — Baysöz Labs <baysozlabs@proton.me>",
        f"CBOM validation: {target}",
        f"Findings: {len(findings)}",
        "",
    ]
    if not findings:
        lines.append("CBOM is valid and contains the required minimum elements.")
    for finding in findings:
        lines.append(f"[{finding.severity.value.upper()}] {finding.rule_id} {finding.path}")
        lines.append(f"  {finding.message}")
    return "\n".join(lines)


def _finding_dict(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "path": finding.path,
        "message": finding.message,
        "witness": finding.witness_dict(),
    }


if __name__ == "__main__":
    run()
