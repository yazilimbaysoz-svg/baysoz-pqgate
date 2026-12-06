"""CycloneDX 1.6 cryptographic bill of materials (CBOM) generation and validation."""

from __future__ import annotations

import hashlib
import json
import uuid

from . import PROJECT_URL, __version__
from .classify import nist_quantum_level
from .model import Asset, AssetKind, Category, Finding, QuantumStatus, ScanResult, Severity

_SCHEMA_URL = "https://cyclonedx.org/schema/bom-1.6.schema.json"
_NAMESPACE = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")

_PRIMITIVE = {
    Category.SIGNATURE: "signature",
    Category.KEY_AGREEMENT: "key-agreement",
    Category.KEY_TRANSPORT: "key-agreement",
    Category.KEM: "kem",
    Category.SYMMETRIC: "block-cipher",
    Category.HASH: "hash",
}

_ASSET_TYPE = {
    AssetKind.CERTIFICATE: "certificate",
    AssetKind.CSR: "certificate",
    AssetKind.PRIVATE_KEY: "related-crypto-material",
    AssetKind.TLS_CONFIG: "protocol",
}


def build_cbom(result: ScanResult) -> dict[str, object]:
    """Build a deterministic CycloneDX 1.6 CBOM from a scan result."""

    components = [_component(asset) for asset in result.assets]
    components.sort(key=lambda item: str(item["bom-ref"]))
    serial = _serial_number(result, components)
    metadata = {
        "timestamp": f"{result.as_of}T00:00:00Z",
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "baysoz-pqgate",
                    "version": __version__,
                    "publisher": "Baysöz Labs",
                    "externalReferences": [{"type": "website", "url": PROJECT_URL}],
                }
            ]
        },
        "component": {
            "type": "application",
            "bom-ref": "urn:pqgate:target",
            "name": "pqgate-scan-target",
            "version": "0",
        },
        "properties": [
            {"name": "pqgate:policy", "value": result.policy},
            {"name": "pqgate:as_of", "value": result.as_of},
            {"name": "pqgate:files_seen", "value": str(result.files_seen)},
        ],
    }
    return {
        "$schema": _SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": metadata,
        "components": components,
    }


def _component(asset: Asset) -> dict[str, object]:
    primary = asset.algorithms[0] if asset.algorithms else None
    algorithm_properties: dict[str, object] = {
        "primitive": _PRIMITIVE.get(primary.category, "other") if primary else "other",
        "executionEnvironment": "software-plain-ram",
        "implementationPlatform": "unknown",
        "certificationLevel": ["none"],
        "nistQuantumSecurityLevel": nist_quantum_level(primary) if primary else 0,
    }
    if primary is not None:
        algorithm_properties["parameterSetIdentifier"] = primary.name
        if primary.family == "ecdsa" and primary.key_bits is not None:
            algorithm_properties["curve"] = primary.name
        if primary.classical_bits is not None:
            algorithm_properties["classicalSecurityLevel"] = primary.classical_bits
    crypto_properties: dict[str, object] = {
        "assetType": _ASSET_TYPE[asset.kind],
        "algorithmProperties": algorithm_properties,
    }
    if asset.kind is AssetKind.CERTIFICATE and asset.extras:
        crypto_properties["certificateProperties"] = {
            "subjectName": asset.subject,
            "issuerName": asset.issuer,
            "notValidBefore": asset.not_before,
            "notValidAfter": asset.not_after,
        }
    component: dict[str, object] = {
        "type": "cryptographic-asset",
        "bom-ref": _bom_ref(asset),
        "name": f"{asset.kind.value}:{asset.identifier}",
        "cryptoProperties": crypto_properties,
    }
    if asset.extras:
        component["properties"] = [
            {"name": f"pqgate:{key}", "value": value} for key, value in asset.extras
        ]
    return component


def _bom_ref(asset: Asset) -> str:
    material = f"{asset.kind.value}|{asset.path}|{asset.identifier}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
    return f"urn:pqgate:asset:{digest}"


def _serial_number(result: ScanResult, components: list[dict[str, object]]) -> str:
    material = {
        "policy": result.policy,
        "as_of": result.as_of,
        "root": result.root,
        "refs": [str(component["bom-ref"]) for component in components],
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return f"urn:uuid:{uuid.uuid5(_NAMESPACE, digest)}"


def validate_cbom(payload: object, path: str = "<cbom>") -> tuple[Finding, ...]:
    """Validate the CBOM minimum elements and return evidence-backed findings."""

    findings: list[Finding] = []
    if not isinstance(payload, dict):
        return (_violation(path, "document", "object", type(payload).__name__),)
    findings.extend(_require(payload, path, "bomFormat", str))
    if payload.get("bomFormat") != "CycloneDX":
        findings.append(_violation(path, "bomFormat", "CycloneDX", payload.get("bomFormat")))
    findings.extend(_require(payload, path, "specVersion", str))
    findings.extend(_require(payload, path, "serialNumber", str))
    findings.extend(_require(payload, path, "version", int))
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict):
        findings.append(_violation(path, "metadata", "object", type(metadata).__name__))
    else:
        findings.extend(_require(metadata, path, "timestamp", str))
        if not isinstance(metadata.get("tools"), (dict, list)):
            findings.append(_violation(path, "metadata.tools", "object or array", None))
    components = payload.get("components")
    if not isinstance(components, list) or not components:
        findings.append(
            _violation(path, "components", "non-empty array", type(components).__name__)
        )
        return tuple(findings)
    for index, component in enumerate(components):
        findings.extend(_validate_component(path, index, component))
    return tuple(findings)


def _validate_component(path: str, index: int, component: object) -> list[Finding]:
    location = f"{path}#/components/{index}"
    if not isinstance(component, dict):
        return [_violation(location, "component", "object", type(component).__name__)]
    findings: list[Finding] = []
    for field in ("type", "name", "bom-ref"):
        findings.extend(_require(component, location, field, str))
    if component.get("type") != "cryptographic-asset":
        return findings
    crypto = component.get("cryptoProperties")
    if not isinstance(crypto, dict):
        findings.append(_violation(location, "cryptoProperties", "object", type(crypto).__name__))
        return findings
    findings.extend(_require(crypto, location, "assetType", str))
    algorithm = crypto.get("algorithmProperties")
    if not isinstance(algorithm, dict):
        findings.append(
            _violation(location, "cryptoProperties.algorithmProperties", "object", None)
        )
        return findings
    findings.extend(_require(algorithm, location, "primitive", str))
    return findings


def _require(payload: dict[str, object], path: str, field: str, expected: type) -> list[Finding]:
    value = payload.get(field)
    if not isinstance(value, expected) or isinstance(value, bool):
        return [_violation(path, field, expected.__name__, value)]
    return []


def _violation(path: str, field: str, expected: str, observed: object) -> Finding:
    return Finding(
        rule_id="PQG009",
        title="CBOM minimum-element violation",
        severity=Severity.MEDIUM,
        path=path,
        message=f"{field} must be {expected}; observed {observed!r}",
        line=1,
        witness=(("field", field), ("expected", expected), ("observed", str(observed))),
        remediation="Regenerate the CBOM with pqgate inventory or complete the missing fields.",
    )


def asset_quantum_summary(assets: tuple[Asset, ...]) -> dict[str, int]:
    """Small helper used by report renderers and tests."""

    summary = {status.value: 0 for status in QuantumStatus}
    for asset in assets:
        for algorithm in asset.algorithms:
            summary[algorithm.quantum.value] += 1
    return summary
