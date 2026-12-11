# QilingGate

[![CI](https://github.com/miscos330/qiling-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/miscos330/qiling-gate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/miscos330/qiling-gate)](https://github.com/miscos330/qiling-gate/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8.0-512bd4.svg)](https://dotnet.microsoft.com/)

> Self-hosted, open-source software licensing, Ed25519 lease signing, and encrypted content-key platform.  
> **Apache-2.0** · **.NET 8** · **SQLite (zero-setup) & PostgreSQL 17** · **Built-in Ed25519 + optional Vault Transit**

[中文说明 (README.zh-CN.md)](./README.zh-CN.md) · [Protocol v2 Spec](./docs/protocol-v2.md) · [Security & Engineering Fixes](./docs/security-and-fixes.md) · [Changelog](./CHANGELOG.md) · [Security Policy](./SECURITY.md)

## Highlights

- **Zero-setup to production**: single unified binary (`QilingGate.Server`) serving Public Protocol v2 API, Admin API, interactive API docs (`/docs`), OpenAPI 3.1 (`/openapi/v1.json`), Prometheus metrics (`/metrics`), and an embedded **bilingual (`EN / 中文`)** light/dark Web Admin Console. Defaults to **SQLite WAL** and switches to **PostgreSQL 17** via one env var (`QILING_STORAGE=postgres`).
- **Built-in Ed25519 signing + zero-downtime key rotation**: keys are AES-256-GCM wrapped at rest using an HKDF key derived from `QILING_PEPPER`. Optional HashiCorp Vault Transit adapter is available behind `ISignerAdapter`, wrapped in an async TTL cache with a bounded negative cache for unknown `kid`s.
- **Device Proof-of-Possession (PoP)**: every lease activation, renewal, deactivation, artifact grant, content-key wrap, and offline checkout is signed by the client's Ed25519 device key against a single-use, tenant-scoped server challenge using unambiguous length-prefixed framing.
- **No silent lockups or mass kicks**:
  - Signing happens strictly **outside** database locks (never `FOR UPDATE` on `products`).
  - Crashed clients' expired seats auto-recover (`expires_at_unix > now`).
  - Atomic two-phase lease renewal protects against signer outages and provides a 15-second same-device idempotent retry window.
  - Unbinding a single device revokes only that device's sessions without bumping license-wide `session_epoch`.
  - Live database revocation checks run on every lease-scoped action so banned licenses cannot mint fresh grants during remaining lease TTL.
- **Multi-Admin RBAC & operational guardrails (`v0.2.0`)**:
  - Role hierarchy **`owner` > `operator` > `auditor`** enforced server-side with self-delete protection (`/admin/api/users`).
  - Per-IP fixed-window rate limiting on auth & public routes (`429 rate_limit_exceeded`).
  - Prometheus `GET /metrics` exporter with optional constant-time bearer token (`QILING_METRICS_TOKEN`).
  - Strictly **in-memory** CSRF tokens (`HttpOnly; SameSite=Strict` cookies, zero `localStorage` usage).
- **Commerce webhooks (Generic + Native Stripe)**: issue, suspend, or revoke licenses via HMAC-SHA256 `POST /v2/hooks/provision` or native **Stripe** `POST /v2/hooks/stripe` (constant-time `Stripe-Signature` `t`/`v1` multi-key verification), plus outbound event webhooks with delivery logs in the console.
- **Encrypted content-key envelopes**: ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM bound to `(tenant, product, license, device_key_id, session_epoch)` AAD.
- **Tamper-evident audit chain**: fields are normalized *before* SHA-256 hashing and stored verbatim; verify end-to-end integrity in the Web console or via `GET /admin/api/audit/verify`.

## Repository Layout

```text
qiling-gate/
├── server/
│   ├── QilingGate.Domain/    # Pure models, Protocol v2 framing, clock policy, crypto, AuditChain
│   ├── QilingGate.Signing/   # LocalEd25519Signer, CachedSignerAdapter, optional VaultTransitSigner
│   ├── QilingGate.Storage/   # Unified IGateStore + SQLite & PostgreSQL linear migrations (001_initial.sql)
│   ├── QilingGate.Server/    # Minimal API host, /metrics, /docs, RBAC & bilingual Web Console (wwwroot/)
│   └── QilingGate.Tests/     # xUnit v3 unit + real PostgreSQL 17 integration tests
├── edge/artifact-gate/       # Optional Cloudflare Worker + R2 + 256-shard Durable Object download gate
├── sdks/
│   ├── cpp/                  # Standalone C++20 header library + Windows CNG/WinHTTP RAII + CMake
│   ├── typescript/           # Zero-dependency WebCrypto Ed25519 SDK (Node 20+ / Bun / Deno)
│   └── python/               # Clean Python 3.10+ SDK
├── scripts/                  # Live HTTP E2E smoke test script (Node 22+)
├── deploy/                   # Dockerfile, docker-compose.yml (SQLite / --profile postgres), .env.example
└── docs/                     # Protocol v2 specification and security fix ledger
```

## Quick Start

### Prebuilt Single-File Binaries / Container

Download `win-x64`, `linux-x64`, or `linux-arm64` archives (with `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/miscos330/qiling-gate/releases), or pull the container image:

```bash
docker pull ghcr.io/miscos330/qiling-gate:latest
```

### Local (.NET 8+ SDK)

```bash
export QILING_PEPPER="utf8:replace-with-at-least-16-chars-dev-secret"
export QILING_ADMIN_USER="admin"
export QILING_ADMIN_PASSWORD="change-me-strong-pass"

dotnet run --project server/QilingGate.Server/QilingGate.Server.csproj
# Web Console: http://127.0.0.1:8080/
# API Docs:    http://127.0.0.1:8080/docs
# Metrics:     http://127.0.0.1:8080/metrics
```

### Docker Compose

```bash
cp deploy/.env.example deploy/.env
# Edit deploy/.env with a generated QILING_PEPPER (`openssl rand -base64 32`) and QILING_ADMIN_PASSWORD
docker compose -f deploy/docker-compose.yml up -d --build
# Optional PostgreSQL 17:
docker compose -f deploy/docker-compose.yml --profile postgres up -d
```

### Run Tests

```bash
dotnet test QilingGate.sln -c Release
```

## Companion Ecosystem

- [**qiling-account**](https://github.com/miscos330/qiling-account) — Self-hosted customer account, email verification, Cloudflare Turnstile, and desktop device-flow identity service.
- [**qiling-storefront**](https://github.com/miscos330/qiling-storefront) — Self-hosted digital license storefront (Next.js 15 + .NET 8 checkout/webhook backend) pairing with QilingGate's `/v2/hooks/provision`.
- [**qiling-tg-support**](https://github.com/miscos330/qiling-tg-support) — Self-hosted Telegram support, ticket intake, text/OCR moderation, and FAQ knowledge-base bot with Web Console.

## Contributing & Security

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
