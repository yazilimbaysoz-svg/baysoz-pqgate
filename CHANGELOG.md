# Changelog

All notable changes to `baysoz-pqgate` are documented here.
Format follows Keep a Changelog; versioning follows Semantic Versioning.

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.

## [1.0.0] — 2026-12-06

### Added

- Offline discovery and parsing of PEM/DER certificates, private keys, CSRs and TLS configs.
- Deterministic quantum classification for RSA, DSA, DH, ECDH, ECDSA, EdDSA, ML-KEM, ML-DSA,
  SLH-DSA, hybrid groups, symmetric ciphers and hashes.
- NIST IR 8547, CNSA 2.0 and inventory-only policy profiles with `--as-of` severity.
- Rules PQG001-PQG014 with bounded witnesses, remediation and stable fingerprints.
- CycloneDX 1.6 CBOM generation with content-derived serial numbers and deterministic ordering.
- CBOM minimum-element validation (`pqgate validate`).
- SARIF 2.1.0 output with `security-severity`, tags and partial fingerprints.
- Expiring waiver file support; expired waivers raise `PQG010` instead of suppressing.
- Text and JSON reports, CI exit codes, and `--fail-on` thresholds.
- `explain` command for a single algorithm classification.
- 96 tests covering classification, parsing, policy, findings, CBOM, SARIF and CLI.

### Security

- Zero findings under Ruff `E,F,W,S,B`.
- Zero findings under Semgrep `p/default`.
- No network calls, no execution of scanned content, no decryption of private keys.

### Verification

- Supreme Grand Jury Tribunal live adversarial run: **UNANIMOUS PASS**.
- Generated CBOM validates with zero `PQG009`.

## [Unreleased]

- See `PLAN.md` for the 1.1 roadmap.

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
