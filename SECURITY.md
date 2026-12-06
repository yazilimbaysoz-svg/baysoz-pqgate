# Security Policy

**Maintainer:** Baysöz Labs <baysozlabs@proton.me>
**Project:** baysoz-pqgate
**Supported versions:** 1.x (current)

## Reporting a vulnerability

Please email **baysozlabs@proton.me** with:

- affected version (`pqgate --version`)
- a minimal reproducer (artifact or command)
- impact assessment and any suggested fix
- whether you intend public disclosure

Do not open a public issue for an unpatched vulnerability. We aim to acknowledge within
3 business days and to provide a remediation plan within 10 business days.

## Scope

In scope:

- parser crashes, hangs or memory exhaustion triggered by crafted certificates, keys,
  CSRs or TLS configs
- incorrect classification that could cause a vulnerable algorithm to be reported safe
- finding suppression bypasses in waivers
- path handling that escapes the scan root or writes outside the output path
- SARIF/CBOM injection that could mislead consumers

Out of scope:

- vulnerabilities in third-party dependencies (report upstream; we will track)
- findings about the scanned artifacts themselves (that is the product's job)
- denial of service by scanning an intentionally enormous local tree within operator control

## Security model

`pqgate` is defensive, offline tooling:

- no network access, no telemetry, no hosted service
- scanned content is never executed or decrypted
- private keys are classified only; encrypted keys are reported, not opened
- output is text/JSON/SARIF only; no shell interpolation
- the only runtime dependency is `cryptography`

The scanned artifacts are treated as untrusted input. The local filesystem and the installed
`cryptography` package are trusted.

## Hardening recommendations

- Run in CI with a read-only checkout and no secrets in the workspace.
- Scope scans to relevant directories; avoid scanning unrelated secret stores.
- Treat private keys as sensitive even though `pqgate` does not decrypt them.
- Keep `cryptography` patched.
- Enforce `--fail-on` in CI and expire waivers deliberately.

## Disclosure

We will credit reporters who wish to be named. Please allow us to ship a fix before public
disclosure. This policy is maintained by **Baysöz Labs** <baysozlabs@proton.me>.
