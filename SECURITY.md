# Security Policy

## Supported Versions

Security fixes are maintained on the `main` branch and published in tagged releases:

| Version | Supported |
| ------- | --------- |
| `0.2.x` | Yes |
| `< 0.2.0` | Upgrade to latest `0.2.x` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
`https://github.com/miscos330/qiling-gate/security/advisories/new`

Include:
- Affected component (`QilingGate.Domain`, `QilingGate.Signing`, `QilingGate.Storage`, `QilingGate.Server`, SDK, or `edge/artifact-gate`).
- Exact version / commit SHA and minimal reproduction steps.
- Impact assessment (e.g., signature bypass, replay, RBAC escalation, CSRF, timing leak, SQL injection).

## Security Design Invariants

- License keys and admin session tokens are stored exclusively as HMAC-SHA256 digests keyed with `QILING_PEPPER`.
- Ed25519 private keys in the local keyring are encrypted at rest with AES-256-GCM using an HKDF-derived subkey.
- Admin sessions use `HttpOnly; SameSite=Strict` cookies plus a strictly **in-memory** CSRF token (never persisted to `localStorage`).
- Invalid or expired session cookies execute read-only lookups without database mutations.
- Sensitive administrative actions require bounded Step-Up authentication (`1–30` minutes, default `10` minutes) and role authorization (`owner > operator > auditor`).
- All cryptographic MAC/token/signature checks use constant-time comparisons.
- Per-IP fixed-window rate limiting protects auth and public endpoints (`429 rate_limit_exceeded`).
