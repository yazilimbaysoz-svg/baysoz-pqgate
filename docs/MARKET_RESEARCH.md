# Market Research — Post-Quantum Cryptographic Inventory & Migration Gates

**Owner:** Baysöz Labs <baysozlabs@proton.me>
**Product:** `baysoz-pqgate`
**Research date:** 2026-12-06 (live `gh` CLI observations)

This document records the ecosystem evidence that justified building `pqgate`, the
competitive landscape, the gap it fills, and the success metrics for the 2026-2027
post-quantum migration window.

---

## 1. Executive summary

Organizations are entering the hard part of post-quantum cryptography (PQC): not choosing
algorithms, but **finding every place classical cryptography is used and proving that the
migration is on schedule**. Certificates, private keys, CSRs and TLS configuration files are
the highest-signal, most auditable artifacts in that inventory.

The market is full of *discovery* tools and low-maturity scripts. It is short on a
**deterministic, offline, time-aware gate** that:

1. parses real X.509 / DER / PEM material rather than grepping strings;
2. classifies quantum vulnerability correctly (including the common Ed25519 misconception);
3. compares findings against dated policy milestones (NIST IR 8547, CNSA 2.0);
4. emits a spec-faithful CycloneDX 1.6 CBOM;
5. fails CI with SARIF 2.1.0 and concrete, bounded evidence;
6. expires exceptions automatically instead of letting waivers rot.

`baysoz-pqgate` is that gate. It is intentionally small, auditable and offline — no agents,
no clusters, no hosted service, no LLM.

---

## 2. Research method

Live signals were mined on 2026-12-06 with the GitHub CLI:

```bash
gh search repos "post-quantum cryptography" --sort stars --limit 10
gh search repos "CBOM cryptographic bill of materials" --sort stars
gh search repos "PQC readiness scanner" --sort stars
gh search issues "CBOM" --limit 12
gh search repos --topic security --sort stars --limit 15
```

The existing Baysöz Labs portfolio (60+ repositories in `existing-repos.json`) was also
reviewed. It contains many offline conformance oracles (RBAC, NetworkPolicy, OAuth/OIDC,
JOSE, SSRF, SBOM reachability, SLSA provenance, Terraform blast radius, gRPC auth, etc.) but
**no cryptographic inventory, CBOM generator/validator or PQC migration gate**. This work is
therefore additive, not a re-skin of an existing internal tool.

---

## 3. Regulatory and ecosystem drivers

| Driver | Relevance to crypto inventory | Product implication |
| --- | --- | --- |
| **NIST IR 8547** (transition to PQC) | Deprecates RSA/ECC after 2030 and disallows it after 2035 | Time-aware severity with `--as-of`; deadlines are data |
| **NSA CNSA 2.0** | Milestones through 2035; software/firmware signing and networking move earlier than the end state | Separate schedules for signatures vs key establishment |
| **CISA / CycloneDX CBOM** | Cryptographic bill of materials with asset, algorithm and protocol properties | Native CycloneDX 1.6 output with `cryptoProperties` |
| **EU Cyber Resilience Act** (main obligations from 2027) | Product security and vulnerability handling across the lifecycle | CI gate + machine-readable evidence + expiring waivers |
| **OWASP / SBOM ecosystem** | CBOM is requested alongside SBOM in dependency and container tooling | SARIF + CBOM artifacts consumable by existing pipelines |
| **Red-team and audit practice** | Need bounded witnesses, not "3 issues found" prose | Every finding carries file, algorithm, key size and deadline |

The common thread is **evidence with a date attached**. A finding that is informational in
2026 must become a release blocker in 2036 without editing YAML. `pqgate` makes severity a
pure function of `(profile, algorithm category, as_of)`.

---

## 4. Observed demand signals

Star counts below are point-in-time observations from the 2026-12-06 `gh` queries; they are
used only to show relative ecosystem maturity.

### 4.1 PQC is now mainstream

`gh search repos "post-quantum cryptography" --sort stars` returned:

| Repository | Stars (observed) | Signal |
| --- | ---: | --- |
| `authelia/authelia` | ~29.8k | Mainstream SSO portal advertises "Post-Quantum Cryptography Ready" |
| `PQClean/PQClean` | ~956 | Clean C implementations of PQC primitives |
| `veorq/awesome-post-quantum` | ~576 | Curated PQC resource list |
| `rustpq/pqcrypto` | ~415 | Rust PQC implementations |
| `ANSSI-FR/MLA` | ~392 | Post-quantum archive format from a national agency |
| `obsTR/quantum-notary` | ~294 | Dilithium-signed SBOM/SBOM notarization |

Demand is no longer experimental. Mainstream identity infrastructure is shipping PQC
readiness claims, which creates an audit need for the *other* side of the equation: what is
still classical?

### 4.2 CBOM tooling is fragmented and immature

`gh search repos "CBOM cryptographic bill of materials" --sort stars` returned a cluster of
0-9 star projects (`cbom4python`, `cbom4cert`, `awesome-cbom`, `TrustAtlas`,
`CipherIQ/cbom-generator`). `gh search repos "PQC readiness scanner"` returned similarly
early-stage projects (0-9 stars), several of which scan live HTTPS endpoints rather than
offline artifacts.

This is the classic pre-consolidation market: many small generators, no widely trusted
oracle, inconsistent output quality.

### 4.3 Open issues describe the real pain

`gh search issues "CBOM"` surfaced recurring, concrete complaints:

- **OWASP dep-scan / blint** — requests for CBOM output with reachability/grade, binary
  cryptography identification, and "CBOM minimum elements" completeness.
- **cdxgen** — a CBOM completeness benchmark and alignment with the CISA CBOM minimum
  elements.
- **certping** — "CBOM export omits discovered certificates" (inventory correctness).
- **pkic/cbom** — "CBOM tool suggestion: Trivy" (users want CBOM inside existing scanners).
- **OpenScanAI/pqc-web** — "Export a CycloneDX CBOM for each scan".

The pain is not "nobody can list algorithms". The pain is **completeness, correctness,
standardization and enforceable CI behaviour**.

---

## 5. Competitive landscape

| Category | Examples | Strength | Gap `pqgate` targets |
| --- | --- | --- | --- |
| Broad scanners | Trivy, Syft/Grype, cdxgen | Huge ecosystems, container/SBOM integration | CBOM depth and time-aware policy gating vary; heavy install/runtime |
| CBOM generators | cbom4python, cbom4cert, CipherIQ | Focused generation | Often generate but do not gate; limited policy modeling |
| Endpoint scanners | PQC readiness scanners | Useful for live services | Require network targets; not offline source/cert inventory |
| Research platforms | CipherAtlas, TrustAtlas, Janus | Rich crypto-agility concepts | Low maturity/adoption; not a stable CLI contract |
| Signing/notarization | quantum-notary | Post-quantum signatures for SBOMs | Solves signing, not discovery or migration deadlines |
| Generic linting | custom scripts, regex | Cheap | False positives, no ASN.1 parsing, no deterministic evidence |

`pqgate` does not try to replace Trivy or cdxgen. It occupies the narrow, high-value slot of
an **offline cryptographic conformance oracle**: a small dependency footprint, byte-level
X.509 parsing, a documented knowledge base, dated policy schedules, CBOM output, and a
SARIF gate that security teams can reason about.

---

## 6. Gap analysis

### 6.1 What is missing today

1. **Deterministic, offline, cert-aware inventory.** Many scanners are string-based. Real
   certificates require ASN.1 parsing to get key type, key size, curve and signature hash
   reliably.
2. **Time-aware policy.** A static "RSA is bad" rule cannot model a 2030 deprecation and a
   2035 ban. Severity must change with the date.
3. **Correct quantum classification.** Ed25519/Ed448 are frequently mislabeled as "modern
   and safe"; they are Shor-vulnerable. Symmetric cryptography is Grover-weakened, not
   broken. Conflating these produces misleading risk.
4. **Bounded evidence.** Findings must name the file, algorithm, key size and deadline so a
   reviewer can reproduce them.
5. **Enforceable, expiring exceptions.** Waivers without expiry become permanent blind
   spots.
6. **CBOM validation, not just generation.** A CBOM that omits certificates or minimum
   elements is worse than no CBOM because it creates false assurance.
7. **SARIF-native gating.** Security teams need results in the same place as code scanning.

### 6.2 Product thesis

> A small, auditable, offline oracle that turns cryptographic artifacts into a dated,
> evidence-backed migration decision — and does one thing well.

---

## 7. Target users and jobs to be done

| User | Job to be done | `pqgate` fit |
| --- | --- | --- |
| AppSec engineer | Find quantum-vulnerable crypto before an audit | `scan`, SARIF, bounded witnesses |
| Platform / SRE | Enforce a migration deadline in CI | `--as-of`, `--fail-on`, exit codes |
| Compliance / GRC | Produce a CBOM with minimum elements | `inventory`, `validate` |
| Red team | Enumerate crypto attack surface and weak TLS | Cert/key/TLS parsing, weak-cipher rules |
| Engineering manager | Track accepted risk without permanent exceptions | Expiring waivers (`PQG010`) |
| Tooling author | Build on a stable, documented model | Typed Python package, deterministic JSON |

---

## 8. Why Python 3.13 + `cryptography`

- **No heavy services:** pure CLI, offline, single runtime dependency.
- **Real parsing:** `cryptography` provides audited X.509/DER/PEM primitives and is already
  ubiquitous in Python security tooling.
- **Deterministic:** no network, no model inference, no randomized output ordering.
- **Auditable:** the policy table and classifier are small enough to review in one sitting.
- **Installable with `uv`:** integrates with modern Python CI in seconds.

Alternatives considered: Rust/Go would reduce the runtime footprint but add build and
distribution complexity without improving the core value (policy + evidence). The
directive explicitly allows Python 3.13+ with `uv`.

---

## 9. Success metrics

| Metric | Target for 1.0 |
| --- | --- |
| Unit/integration tests | 100% pass, deterministic, no network |
| Static analysis | Ruff `E,F,W,S,B` zero findings |
| Security scan | Semgrep `p/default` zero findings |
| CBOM round-trip | Generated CBOM validates with zero `PQG009` |
| False-positive control | Every finding has an explicit witness |
| CI integration | SARIF 2.1.0 + exit codes documented and tested |
| Runtime | < 2 seconds on a 100-file fixture tree |

---

## 10. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Classifier drift from NIST/NSA guidance | Policy is data; document sources; allow `inventory` profile |
| Misclassifying EdDSA as safe | Explicit tests assert Ed25519/Ed448 are Shor-vulnerable |
| CBOM schema churn | Target CycloneDX 1.6; validate minimum elements; tests pin structure |
| Malicious input (parser DoS) | Read-only parsing, bounded file discovery, no execution; see threat model |
| Waiver abuse | Waivers must expire; expired waivers raise `PQG010` |
| Over-claiming completeness | Findings are scoped to parsed artifacts; unparsed input raises `PQG012`/`PQG013` |

---

## 11. Decision

Build **`baysoz-pqgate`**: an offline, deterministic PQC inventory and migration gate with
CycloneDX 1.6 CBOM and SARIF 2.1.0, maintained by **Baysöz Labs**
<baysozlabs@proton.me>.

It is non-trivial, non-redundant with the existing portfolio, aligned with 2026-2027
regulatory deadlines, and small enough to be trusted.
