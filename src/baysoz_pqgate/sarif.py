"""SARIF 2.1.0 renderer for CI security gates."""

from __future__ import annotations

from . import PROJECT_URL, __version__
from .findings import RULES
from .model import Finding, ScanResult, Severity

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}


def build_sarif(result: ScanResult) -> dict[str, object]:
    """Render deterministic SARIF with rule metadata and fingerprints."""

    rules = [
        {
            "id": rule.id,
            "name": rule.title.replace(" ", ""),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation, "markdown": rule.remediation},
            "helpUri": f"{PROJECT_URL}/blob/main/docs/ARCHITECTURE.md#rule-{rule.id.lower()}",
            "defaultConfiguration": {"level": _LEVEL[rule.default_severity]},
            "properties": {
                "tags": ["security", "post-quantum", rule.category],
                "security-severity": _SECURITY_SEVERITY[rule.default_severity],
            },
        }
        for rule in sorted(RULES, key=lambda item: item.id)
    ]
    results = [_result(finding) for finding in result.findings]
    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-pqgate",
                        "fullName": "baysoz-pqgate — Baysöz Labs",
                        "version": __version__,
                        "informationUri": PROJECT_URL,
                        "organization": "Baysöz Labs",
                        "semanticVersion": __version__,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "policy": result.policy,
                            "as_of": result.as_of,
                            "files_seen": result.files_seen,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def _result(finding: Finding) -> dict[str, object]:
    witness = finding.witness_dict()
    return {
        "ruleId": finding.rule_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    "region": {"startLine": max(finding.line, 1)},
                }
            }
        ],
        "partialFingerprints": {
            "pqgate/v1": finding.fingerprint_key,
        },
        "properties": {
            "severity": finding.severity.value,
            "security-severity": _SECURITY_SEVERITY[finding.severity],
            "witness": witness,
            "remediation": finding.remediation,
        },
    }
