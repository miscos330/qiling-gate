# QilingGate Protocol v2 Specification

## 1. Length-Prefixed Canonical Encoding

Every signed or hashed structured tuple is encoded as a sequence of UTF-8 byte-length-prefixed lines:

```text
<utf8_byte_length>:<utf8_bytes>\n
```

Example for `["foo\nbar", "baz"]`:

```text
7:foo
bar
3:baz
```

This eliminates newline/delimiter smuggling between adjacent fields across Server (C#), Edge Worker (TypeScript), and all SDKs (C++20, TypeScript, Python).

## 2. Unified Time & Expiry Boundaries

- **Expired rule**: a credential, lease, challenge, or grant is expired if and only if `expires_at_unix <= now_unix`.
- **Not-before leeway**: newly issued leases and artifact grants set `not_before_unix = issued_at_unix - QILING_NBF_LEEWAY_SECONDS` (default `5`).
- **Active window check**: `not_before_unix <= now_unix + max_clock_skew` **and** `expires_at_unix + max_clock_skew > now_unix`.
- **Client clock synchronization**: every `POST /v2/challenges` response includes `server_unix`. Clients MUST compute `offset = server_unix - local_unix` and sign PoP timestamps with `local_unix + offset` rather than raw local wall-clock time.
- **Renewal grace window**: a lease may be renewed while `now_unix < expires_at_unix + grace_seconds`.

## 3. Device Key Proof-of-Possession (PoP)

- Key type: raw 32-byte **Ed25519** public key encoded as unpadded `base64url`.
- `device_key_id`: `"dk_" + hex(SHA-256(raw_pub_32)[0..12])` (lowercase).
- Signed message:

```text
canonical_encode([
  "qg-pop-v2",
  purpose,             // activate | renew | deactivate | artifact_grant | content_key | offline_checkout
  tenant_slug_lower,
  challenge_id,
  nonce_base64url,
  device_key_id,
  decimal(timestamp_unix),
  body_sha256_hex_lower
])
```

- Challenge consumption validates `tenant_id` and `purpose` **before** setting `consumed_at_unix`.

## 4. Signed Envelope Format

```json
{
  "algorithm": "Ed25519",
  "key_id": "ed25519_1780000000_a1b2c3d4e5f6",
  "payload_base64_url": "<base64url(utf8_json)>",
  "signature_base64_url": "<base64url(ed25519_sig_64)>"
}
```

Signing input (ASCII bytes): `"{algorithm}.{key_id}.{payload_base64_url}"`.

## 5. Edge Artifact Gate Sharding & Headers

- Shard key: `hex(SHA-256(token_id)[0])` (`"00"`..`"ff"`, 256 balanced Durable Object shards).
- Required headers on `GET`/`HEAD /protected/<artifact_path>`:
  - `X-QG-Grant`: `base64url(json(SignedEnvelope))`
  - `X-QG-Device-Pub`: `base64url(raw_ed25519_pub_32)`
  - `X-QG-Timestamp`: unix seconds
  - `X-QG-Nonce`: per-request unique nonce
  - `X-QG-Signature`: `base64url(Ed25519_sign(canonical_encode(["qg-edge-pop-v2", method, path, token_id, device_key_id, ts, nonce])))`
