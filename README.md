# QilingGate

> Self-hosted, open-source software licensing, Ed25519 lease signing, and encrypted content-key platform.  
> **Apache-2.0** · **.NET 8** · **SQLite (zero-setup) & PostgreSQL 17** · **Built-in Ed25519 + optional Vault Transit**

[中文说明 (README.zh-CN.md)](./README.zh-CN.md) · [Protocol v2 Spec](./docs/protocol-v2.md) · [Security & Engineering Fixes](./docs/security-and-fixes.md)

## Highlights

- **Zero-setup to production**: single unified binary (`QilingGate.Server`) serving Public Protocol v2 API, Admin API, OpenAPI 3.1 (`/openapi/v1.json`), and an embedded light/dark Web Admin Console. Defaults to **SQLite WAL** and switches to **PostgreSQL 17** via one env var (`QILING_STORAGE=postgres`).
- **Built-in Ed25519 signing + zero-downtime key rotation**: keys are AES-256-GCM wrapped at rest using an HKDF key derived from `QILING_PEPPER`. Optional HashiCorp Vault Transit adapter is available behind `ISignerAdapter`, wrapped in an async TTL cache with a bounded negative cache for unknown `kid`s.
- **Device Proof-of-Possession (PoP)**: every lease activation, renewal, deactivation, artifact grant, content-key wrap, and offline checkout is signed by the client's Ed25519 device key against a single-use, tenant-scoped server challenge using unambiguous length-prefixed framing.
- **No silent lockups or mass kicks**:
  - Signing happens strictly **outside** database locks (never `FOR UPDATE` on `products`).
  - Crashed clients' expired seats auto-recover (`expires_at_unix > now`).
  - Atomic two-phase lease renewal protects against signer outages and provides a 15-second same-device idempotent retry window.
  - Unbinding a single device revokes only that device's sessions without bumping license-wide `session_epoch`.
  - Live database revocation checks run on every lease-scoped action so banned licenses cannot mint fresh grants during remaining lease TTL.
- **Provider-agnostic commerce webhooks**: issue, suspend, or revoke licenses from Stripe, Paddle, LemonSqueezy, Telegram bots, or custom storefronts via HMAC-SHA256 signed `POST /v2/hooks/provision`, plus outbound event webhooks with delivery logs.
- **Encrypted content-key envelopes**: ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM bound to `(tenant, product, license, device_key_id, session_epoch)` AAD.
- **Tamper-evident audit chain**: fields are normalized *before* SHA-256 hashing and stored verbatim; verify end-to-end integrity in the Web console or via `GET /admin/api/audit/verify`.

## Repository Layout

```text
qiling-gate/
├── server/
│   ├── QilingGate.Domain/    # Pure models, Protocol v2 framing, clock policy, crypto, AuditChain
│   ├── QilingGate.Signing/   # LocalEd25519Signer, CachedSignerAdapter, optional VaultTransitSigner
│   ├── QilingGate.Storage/   # Unified IGateStore + SQLite & PostgreSQL linear migrations (001_initial.sql)
│   ├── QilingGate.Server/    # Minimal API host + embedded Web Admin Console (wwwroot/)
│   └── QilingGate.Tests/     # xUnit v3 verification suite
├── edge/artifact-gate/       # Optional Cloudflare Worker + R2 + 256-shard Durable Object download gate
├── sdks/
│   ├── cpp/                  # Standalone C++20 header library + Windows CNG/WinHTTP RAII + CMake
│   ├── typescript/           # Zero-dependency WebCrypto Ed25519 SDK (Node 20+ / Bun / Deno)
│   └── python/               # Clean Python 3.10+ SDK
├── deploy/                   # Dockerfile, docker-compose.yml (SQLite / --profile postgres), .env.example
└── docs/                     # Protocol v2 specification and security fix ledger
```

## Quick Start

### Local (.NET 8+ SDK)

```bash
export QILING_PEPPER="utf8:replace-with-at-least-16-chars-dev-secret"
export QILING_ADMIN_USER="admin"
export QILING_ADMIN_PASSWORD="change-me-strong-pass"

dotnet run --project server/QilingGate.Server/QilingGate.Server.csproj
# Open http://127.0.0.1:8080/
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

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
