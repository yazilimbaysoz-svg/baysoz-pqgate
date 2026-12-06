# PLAN — baysoz-pqgate

**Owner:** Baysöz Labs <baysozlabs@proton.me>
**Current release:** 1.0.0
**Horizon:** 2026-2027 PQC migration window

## Vision

Make post-quantum migration decisions reproducible. A security team should be able to point
`pqgate` at a repository or artifact bundle, get a dated CBOM and SARIF report, and defend
every finding with a bounded witness.

## 1.0.0 — shipped

- [x] Offline discovery of PEM/DER certificates, keys, CSRs and TLS configs
- [x] Table-driven quantum classification (Shor / Grover / broken / PQC-safe / hybrid)
- [x] NIST IR 8547 and CNSA 2.0 policy schedules with `--as-of` severity
- [x] Rules PQG001-PQG014 with evidence and remediation
- [x] CycloneDX 1.6 CBOM generation and minimum-element validation
- [x] SARIF 2.1.0 output with fingerprints and security-severity
- [x] Expiring waivers with stale-waiver findings
- [x] Text/JSON reports and CI exit codes
- [x] Test, Ruff and Semgrep zero-defect gates
- [x] Supreme Grand Jury live adversarial run: UNANIMOUS PASS

## 1.1 — next

- [ ] PKCS#12 / JKS inventory (metadata-only, no decryption) with explicit blind-spot findings
- [ ] OpenSSL/Envoy cipher-string parsing beyond nginx directives
- [ ] Optional `--baseline` diff mode against a previous CBOM (new/changed/removed assets)
- [ ] Configurable rule severity overrides with schema validation
- [ ] Machine-readable policy file with source citations

## 1.2 — later

- [ ] Hybrid handshake simulator for TLS 1.3 group negotiation (offline model only)
- [ ] Composite attestations binding a CBOM to a commit and build
- [ ] Additional profiles (PCI, internal post-2035 baseline)
- [ ] CBOM-to-SBOM linkage by component identity

## Quality gates (must stay green)

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
uv run pqgate --version
uv run pqgate scan examples --as-of 2026-01-01 --fail-on high
```

## Release checklist

1. All tests pass; no network required.
2. Ruff has zero findings.
3. Semgrep `p/default` has zero findings.
4. `pqgate --version` and `--help` attribute Baysöz Labs <baysozlabs@proton.me>.
5. README output matches the released CLI.
6. Generated CBOM validates with zero `PQG009`.
7. Tribunal run recorded in `docs/ARCHITECTURE.md`.

## Non-goals

- Live network scanning, exploitation or code execution.
- Full certificate path validation or OCSP/CRL.
- Hosted services, databases, agents or local LLM inference.

## Attribution

All releases are maintained by **Baysöz Labs** <baysozlabs@proton.me>.
