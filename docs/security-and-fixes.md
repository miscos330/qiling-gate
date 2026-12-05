# Security Model & Engineering Fix Ledger

QilingGate v0.1.0 is a clean-room redesign resolving 18 reliability, concurrency, and security defects identified in earlier internal prototypes:

| # | Defect Category | Root-Cause Fix in QilingGate | Primary Location |
|---|---|---|---|
| 1 | Global product row lock + uncached remote signing inside TX | Lock only the single `licenses` row (`FOR UPDATE` in Postgres); sign strictly outside DB transactions; TTL-cache signer keys | `RelationalGateStore.cs`, `LicensingEngine.cs`, `Signers.cs` |
| 2 | Single Durable Object shard hotspot (`prefix.slice(0,2)`) | Shard uniformly across 256 buckets via `SHA-256(token_id)[0]` | `ProtocolV2.cs`, `edge/artifact-gate/src/index.ts` |
| 3 | Download token `403` on slight origin/edge clock skew | Issue `not_before_unix = issued_at - 5s`; enforce `maxClockSkewSeconds` leeway on both `nbf` and `exp` | `ProtocolV2.cs`, `edge/artifact-gate/src/index.ts` |
| 4 | Revoked license keeps minting actions during lease TTL | Live DB authorization (`AuthorizeLiveLeaseAsync`) runs on artifact grants, content keys, and offline checkout | `RelationalGateStore.cs`, `LicensingEngine.cs` |
| 5 | Edge `/protected/` default-open & bearer-only without hash check | Fail-closed auth; per-request Ed25519 PoP; object SHA-256 verification against grant | `edge/artifact-gate/src/index.ts` |
| 6 | Crashed client permanently leaks concurrent seat | Count only `status = 0 AND expires_at_unix > @now`, plus lazy & background expiry sweep | `RelationalGateStore.cs`, `ApiContracts.cs` |
| 7 | Non-atomic renewal triggering false replay mass-kick | Two-phase renew (`PrepareRenew` → sign → CAS `CommitRenew`) + 15s same-device idempotent retry grace | `LicensingEngine.cs`, `RelationalGateStore.cs` |
| 8 | Custom pseudo-attestation & self-referential nonce overload | Removed; replaced with real Ed25519 PoP requiring explicit server-side `expectedChallengeId` and `expectedNonce` | `ProtocolV2.cs` |
| 9 | Dual-host pepper derivation mismatch | Unified binary + single `KeyHasher.FromConfig()` requiring explicit `base64:`, `hex:`, or `utf8:` prefix | `CryptoPrimitives.cs` |
| 10 | Unthrottled unknown `kid` DoS + sync `.GetAwaiter().GetResult()` | Fully async signer pipeline + bounded LRU/TTL negative cache for unknown `kid`s + null guards | `Signers.cs` |
| 11 | Missing `SERIALIZABLE (40001)` retry loop | `SerializableRetry.ExecuteAsync` with exponential backoff + jitter on `40001` and `40P01` | `RelationalGateStore.cs` |
| 12 | Client local wall-clock signing & out-of-repo CMake paths | All SDKs sync offset from `server_unix`; standalone C++20 `CMakeLists.txt` with zero external relative paths | `sdks/cpp/`, `sdks/typescript/`, `sdks/python/` |
| 13 | Single-device unbind kicking sibling devices | `SetDeviceStatusAsync` revokes only that device's sessions without incrementing `license.session_epoch` | `RelationalGateStore.cs` |
| 14 | Dead `GraceSeconds`, missing `device.status` on renew, `<=` vs `>=` drift | Unified `expires_at <= now` everywhere; `PrepareRenewAsync` checks `device.Status == Active` and honors `GraceSeconds` | `ProtocolV2.cs`, `RelationalGateStore.cs` |
| 15 | Edge one-shot burned on `HEAD`/`404`/`416`/Range + backup ingest flaws | Check `head`/digest/Range before DO claim; resumable Range bound to same device; constant-time secret + streaming R2 `put` + no-overwrite `409` | `edge/artifact-gate/src/index.ts` |
| 16 | Admin 1-day step-up, write-on-invalid-cookie, `localStorage` CSRF | Step-up hard-clamped `60..1800s` (default `600s`); read-only session lookup; CSRF held strictly in JS module memory | `Program.cs`, `wwwroot/app.js` |
| 17 | `AuditChain` verify mismatch, delimiter smuggling, split build whitelist | Normalize-before-hash stored verbatim; length-prefixed `CanonicalRequest`; single DB `accepted_builds` list | `AuditChain.cs`, `ProtocolV2.cs`, `RelationalGateStore.cs` |
| 18 | Duplicate migration numbers, NTP-hostile check, unbounded challenges | Single linear `001_initial.sql`; no `consumed_at >= issued_at` constraint; automated challenge purging | `Migrations/*/001_initial.sql`, `ApiContracts.cs` |
