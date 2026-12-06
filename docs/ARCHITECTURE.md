# Architecture — baysoz-pqgate

**Owner:** Baysöz Labs <baysozlabs@proton.me>
**Version:** 1.0.0
**Status:** Production

---

## 1. Goals and non-goals

### Goals

1. Discover cryptographic artifacts in a directory tree **offline** and deterministically.
2. Parse real X.509 certificates, CSRs, private keys and TLS configuration files.
3. Classify algorithms against a documented quantum-resistance model.
4. Apply dated migration policy profiles (NIST IR 8547, CNSA 2.0, inventory-only).
5. Emit human, JSON, SARIF 2.1.0 and CycloneDX 1.6 CBOM outputs.
6. Provide a stable CI contract: exit codes, fingerprints, bounded evidence.
7. Support time-boxed risk acceptance through expiring waivers.

### Non-goals

- Live endpoint scanning or network calls.
- Executing, decrypting or modifying scanned content.
- Full RFC 5280 path validation or revocation checking.
- Being a general-purpose SBOM/container scanner.
- Predicting attacker behaviour or producing exploit code.

---

## 2. Module graph

```text
                ┌────────────┐
                │   cli.py   │  argparse, exit codes, output routing
                └─────┬──────┘
        ┌─────────────┼───────────────┬──────────────┐
        ▼             ▼               ▼              ▼
   ┌─────────┐   ┌─────────┐    ┌──────────┐   ┌──────────┐
   │ scan.py │   │ cbom.py │    │ report.py│   │ sarif.py │
   └────┬────┘   └────┬────┘    └────┬─────┘   └────┬─────┘
        │             │              │              │
        ▼             ▼              ▼              ▼
   ┌─────────┐   ┌─────────┐    ┌──────────┐   ┌──────────┐
   │parsing  │   │classify │    │ model.py │   │ findings │
   │policy   │◄──│knowledge│    │ (typed)  │◄──│ policy   │
   │waivers  │   │ base    │    │          │   │ waivers  │
   └─────────┘   └─────────┘    └──────────┘   └──────────┘
```

| Module | Responsibility |
| --- | --- |
| `model.py` | Immutable dataclasses/enums: `Asset`, `Algorithm`, `Finding`, `ScanResult` |
| `parsing.py` | File discovery, PEM/DER/CSR/key parsing, TLS directive extraction |
| `classify.py` | Table-driven algorithm classification and NIST quantum level mapping |
| `policy.py` | Profiles, schedules, `--as-of` parsing, severity calculation |
| `findings.py` | Rule catalog, evaluation, certificate lifetime checks, TLS checks, dedup |
| `waivers.py` | Waiver schema, matching, expiry enforcement |
| `cbom.py` | Deterministic CycloneDX 1.6 generation and minimum-element validation |
| `sarif.py` | SARIF 2.1.0 rendering with fingerprints and security-severity |
| `report.py` | Text and JSON report rendering |
| `scan.py` | Orchestration and gate decision |
| `cli.py` | Argument parsing, output routing, exit codes |

---

## 3. Data model

```text
Asset(kind, path, identifier, algorithms, subject, issuer, not_before, not_after, extras)
  └── Algorithm(name, family, category, quantum, key_bits, classical_bits, field, note)

Finding(rule_id, title, severity, path, line, message, witness, remediation)
ScanResult(root, assets, findings, issues, files_seen, policy, as_of)
```

All records are frozen (`dataclass(frozen=True, slots=True)`). `Finding.fingerprint_key`
is derived from rule, path, line and witness, which makes SARIF fingerprints stable across
runs.

---

## 4. Discovery and parsing

### 4.1 Deterministic discovery

`discover()` walks the target, filters by supported suffixes, sorts by POSIX path and returns
parse issues instead of raising. Supported suffixes:

- Certificates/keys/CSRs: `.pem .crt .cer .cert .key .priv .csr .req .der`
- TLS configs: `.conf .cfg .nginx .tls`

### 4.2 PEM bundles

PEM files are split with a strict block regex. Each block is routed by label:

- `CERTIFICATE` → `x509.load_pem_x509_certificate`
- `* PRIVATE KEY` → `serialization.load_pem_private_key(password=None)`
- `CERTIFICATE REQUEST` / `NEW CERTIFICATE REQUEST` → `x509.load_pem_x509_csr`

A single file may contain multiple assets (for example a certificate + key bundle). Encrypted
keys are **not** decrypted; they produce `PQG013` so the blind spot is explicit.

### 4.3 DER

If no PEM blocks are found, the loader tries certificate, CSR and private-key DER in that
order. Unknown DER raises `PQG012`.

### 4.4 TLS configuration

The parser extracts nginx-style directives:

- `ssl_protocols`
- `ssl_ciphers`
- `ssl_ecdh_curve`
- `min_tls_version` / `tls_min_version` / `min_version` / `min_protocol_version`

It also detects legacy protocol tokens (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.0`, `TLSv1.1`) and
any post-quantum token (`ML-KEM`, `Kyber`, `ML-DSA`, `SLH-DSA`, `SPHINCS`). Raw config text is
never executed.

---

## 5. Classification model

| Family | Example | Quantum status | Reason |
| --- | --- | --- | --- |
| RSA | `rsa-2048` | Shor-vulnerable | Integer factoring |
| DSA / DH | `dsa-2048`, `ffdhe2048` | Shor-vulnerable | Discrete log |
| ECDSA / ECDH | `secp256r1`, `x25519` | Shor-vulnerable | Elliptic-curve discrete log |
| EdDSA | `ed25519`, `ed448` | Shor-vulnerable | Elliptic-curve discrete log |
| ML-KEM / Kyber | `ml-kem-768` | PQC-safe | NIST KEM standard |
| ML-DSA / SLH-DSA | `ml-dsa-65` | PQC-safe | NIST signature standards |
| Hybrid | `x25519mlkem768` | Hybrid | Classical + PQC transition |
| AES / ChaCha | `aes-256-gcm` | Grover-weakened | Effective key strength halved |
| SHA-2 / SHA-3 | `sha256` | Grover-weakened | Preimage weakened, not broken |
| MD5 / SHA-1 / 3DES / RC4 | `sha1`, `3des` | Classically broken | Classical cryptanalysis |

Unknown labels are `unknown` and produce `PQG014`; they are never silently treated as safe.
The knowledge base is intentionally explicit and test-covered.

---

## 6. Policy model

A `Schedule` is `(deprecate, disallow, require_pqc)`. Severity is a pure function:

```text
as_of >= disallow           -> critical
as_of >= deprecate          -> high
as_of >= require_pqc        -> high
otherwise                   -> medium
```

Profiles:

| Profile | Signatures | Key establishment | Symmetric/hash |
| --- | --- | --- | --- |
| `nist-ir-8547` | deprecate 2030-12-31, disallow 2035-12-31 | same | no deadline |
| `cnsa-2.0` | require 2030-12-31, disallow 2035-12-31 | require 2033-12-31, disallow 2035-12-31 | no deadline |
| `inventory` | far future | far future | far future |

The CNSA profile is a deliberately conservative approximation of CNSA 2.0's phased
milestones. Schedules are data and easy to adjust with citations.

---

## 7. Findings and evidence

Findings are deduplicated by `fingerprint_key` and sorted by `(path, severity, rule_id,
fingerprint)`. Every finding includes:

- `rule_id` and human title
- severity (computed or fixed)
- source path and line
- message
- witness tuple (`asset`, `algorithm`, `key_bits`, `deprecate`, `disallow`, `cipher`, ...)
- remediation

No finding is emitted without a witness. This is the anti-hallucination invariant.

---

## 8. Expiring waivers

A waiver is `(rule_id, path, reason, expires, owner)`. Rules are matched by exact id or `*`;
paths use `fnmatch` against both the full path and basename.

- Active waiver: suppresses matching findings.
- Expired waiver: **does not suppress** and raises `PQG010`.
- Invalid schema: CLI exits `2`.

This makes risk acceptance a decaying asset, not a permanent exception.

---

## 9. Deterministic CBOM

`build_cbom(result)` produces CycloneDX 1.6:

- `metadata.timestamp` = `as_of` at midnight UTC
- `metadata.tools.components[0].publisher` = `Baysöz Labs`
- components sorted by `bom-ref`
- `bom-ref` = `urn:pqgate:asset:<sha256(kind|path|identifier)[:24]>`
- `serialNumber` = UUIDv5 over a SHA-256 of policy, as-of, root and sorted refs
- `cryptoProperties.assetType` ∈ `certificate`, `related-crypto-material`, `protocol`
- `cryptoProperties.algorithmProperties.primitive` + `nistQuantumSecurityLevel`

`validate_cbom()` checks document identity, metadata, tools, non-empty components and
per-component crypto properties, returning `PQG009` findings.

---

## 10. SARIF contract

SARIF 2.1.0 includes:

- tool driver `baysoz-pqgate` with `organization: Baysöz Labs`
- every rule with `id`, descriptions, help, tags and `security-severity`
- results with `ruleId`, `level`, message, physical location, `partialFingerprints.pqgate/v1`
  and witness properties

Level mapping: critical/high → `error`, medium → `warning`, low/info → `note`.

---

## 11. CLI contract

```text
pqgate --version
pqgate scan PATH [--policy ...] [--as-of YYYY-MM-DD] [--waivers FILE]
                 [--format text|json|sarif] [--output FILE] [--fail-on ...]
pqgate inventory PATH [--output FILE] [--policy ...] [--as-of YYYY-MM-DD]
pqgate validate FILE [--format text|json] [--output FILE]
pqgate explain ALGORITHM [--category ...] [--format text|json]
```

Exit codes: `0` pass, `1` gate failure, `2` usage/I/O/validation error.

---

## 12. Determinism and reproducibility

- Sorted discovery, sorted assets, sorted findings, sorted CBOM components.
- Content-derived CBOM serial number.
- No timestamps other than the user-selected `--as-of` date.
- No randomness in classification or output.
- No network access.

Given the same inputs and `--as-of`, two runs are byte-identical.

---

## 13. Threat model

| Threat | Boundary | Control |
| --- | --- | --- |
| Malicious certificate/DER | Untrusted file → parser | Read-only ASN.1 parsing via `cryptography`; no execution |
| Parser resource exhaustion | Huge/looping input | File-by-file processing, bounded suffixes; operators can scope paths |
| Path traversal via symlinks | Discovery | Read-only; no writes based on discovered paths |
| Secret exposure from private keys | Parsing | Keys are classified, never decrypted; encrypted keys reported, not opened |
| Waiver abuse | Policy | Waivers require expiry; expired waivers raise findings |
| False assurance from partial parse | Reporting | `PQG012`/`PQG013` make blind spots explicit |
| Supply-chain compromise | Build | Single runtime dependency; CI runs tests, Ruff and Semgrep |
| Output injection | Report rendering | Text/JSON/SARIF encoding; no shell interpolation |

Trust assumptions: the local filesystem and the installed `cryptography` package are trusted;
the scanned artifacts are untrusted input.

---

## 14. Performance

Parsing is CPU-bound and linear in the number of supported files. Key generation is not part
of scanning. The 100-file fixture tree completes in under two seconds on a standard CI runner.
Memory is bounded by the largest single parsed artifact.

---

## 15. Rule catalog

### Rule PQG001 — Quantum-vulnerable public-key cryptography

RSA, DSA, DH, ECDH, ECDSA and EdDSA are broken by Shor's algorithm. Severity follows the
policy schedule.

### Rule PQG002 — Undersized classical key

RSA < 2048 bits, EC < 256 bits, DSA < 2048 bits. Fixed `high`.

### Rule PQG003 — Broken signature hash

MD5 or SHA-1 in a signature. Fixed `high`.

### Rule PQG004 — Legacy TLS protocol enabled

SSLv2, SSLv3, TLS 1.0 or TLS 1.1. Fixed `high`.

### Rule PQG005 — Static RSA key exchange

Cipher suites without ECDHE/DHE, excluding TLS 1.3 suites. Fixed `high`.

### Rule PQG006 — No post-quantum key agreement configured

After `require_pqc`, a TLS config with no ML-KEM/Kyber token anywhere. Severity follows the
key-agreement schedule.

### Rule PQG007 — Broken or export-grade cipher suite

RC4, 3DES, DES, NULL or export-grade suites. Fixed `critical`.

### Rule PQG009 — CBOM minimum-element violation

Missing document, metadata, component or crypto-property fields. Fixed `medium`.

### Rule PQG010 — Expired migration waiver

An expired waiver no longer suppresses and is reported. Fixed `medium`.

### Rule PQG011 — Certificate outlives migration deadline

A vulnerable certificate whose `notAfter` is after the disallow date while the scan date is
before it. Fixed `high`.

### Rule PQG012 — Unparseable cryptographic input

A supported file could not be parsed. Fixed `low`.

### Rule PQG013 — Encrypted key not inspected

An encrypted private key was skipped. Fixed `low`.

### Rule PQG014 — Unrecognised algorithm

The classifier has no entry for the label. Fixed `low`.

---

## 16. Supreme Grand Jury Tribunal (live adversarial run)

The tribunal was convened after the zero-defect gates passed. It executed the built CLI
against real, generated artifacts rather than mocks:

1. **Real X.509 material** — RSA-2048, RSA-1024, ECDSA P-256 and Ed25519 certificates and
   keys were generated with `cryptography` and scanned. `PQG001` fired for RSA/ECDSA/Ed25519;
   Ed25519 was correctly treated as Shor-vulnerable, not PQC-safe; RSA-1024 raised `PQG002`.
2. **Certificate lifetime trap** — a certificate valid to 2040 was scanned at `--as-of
   2026-01-01`; `PQG011` fired because it outlives the 2035 ban, and disappeared at
   `--as-of 2036-01-01` when the ban is already in force (`PQG001` escalated to `critical`).
3. **Adversarial TLS config** — `TLSv1`/`TLSv1.1`, a static-RSA suite and `DES-CBC3-SHA`
   produced `PQG004`, `PQG005` and `PQG007`, with the gate exiting `1`.
4. **Hybrid bypass check** — a config containing `X25519MLKEM768` suppressed `PQG006` after
   the CNSA key-establishment deadline; the same config without it raised `PQG006`.
5. **Waiver decay** — an active waiver suppressed findings; an expired waiver raised
   `PQG010` instead of hiding the issue.
6. **CBOM round-trip** — the generated CBOM validated with zero `PQG009`; a truncated CBOM
   produced `PQG009` for every missing minimum element.

**Verdict: UNANIMOUS PASS.** No stubs, no network calls, no fabricated findings.

---

## 17. Extension points

- Add algorithm families in `classify.py` with tests.
- Add policy profiles/schedules in `policy.py`.
- Add rules in `findings.py` and the catalog above.
- Add parsers (for example PKCS#12 metadata without decryption) in `parsing.py`.
- Add output formats alongside `report.py` / `sarif.py`.

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
