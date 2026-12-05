// QilingGate Generic Edge Artifact Gate (Cloudflare Workers + R2 + SQLite Durable Objects)
// Fixes: "ag" single-shard DO hotspot, nbf clock-skew 403, default-open auth, bearer-only grants,
// missing artifact SHA-256 verification, HEAD/404/416/Range premature burn, and non-constant-time backup ingest.

export interface Env {
  ARTIFACTS: R2Bucket;
  BACKUPS?: R2Bucket;
  GRANT_LEDGER: DurableObjectNamespace;
  SIGNING_PUBLIC_KEYS_JSON: string; // JSON map: { "<kid>": "<base64url-32B-ed25519-pub>" }
  MAX_CLOCK_SKEW_SECONDS?: string;
  BACKUP_INGEST_SECRET?: string;
}

interface SignedEnvelope {
  algorithm: string;
  key_id: string;
  payload_base64_url: string;
  signature_base64_url: string;
}

interface ArtifactGrantPayload {
  version: number;
  token_id: string;
  shard_hint: string;
  tenant_id: string;
  product_code: string;
  license_id: string;
  device_key_id: string;
  session_epoch: number;
  artifact_path: string;
  artifact_sha256_hex: string;
  one_shot: boolean;
  issued_at_unix: number;
  not_before_unix: number;
  expires_at_unix: number;
}

const textEnc = new TextEncoder();

export function base64UrlDecode(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hexEncode(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function canonicalEncode(fields: string[]): Uint8Array {
  const chunks = fields.map((f) => {
    const b = textEnc.encode(f);
    const hdr = textEnc.encode(`${b.byteLength}:`);
    const out = new Uint8Array(hdr.byteLength + b.byteLength + 1);
    out.set(hdr, 0);
    out.set(b, hdr.byteLength);
    out[out.byteLength - 1] = 0x0a;
    return out;
  });
  const total = chunks.reduce((a, c) => a + c.byteLength, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
  return merged;
}

export function constantTimeEqual(a: string, b: string): boolean {
  const ba = textEnc.encode(a);
  const bb = textEnc.encode(b);
  const len = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

/** Balanced 256-way DO sharding via SHA-256(tokenId)[0] instead of tokenId.slice(0,2) ("ag" hotspot). */
export async function computeShardHex(tokenId: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEnc.encode(tokenId));
  return hexEncode(new Uint8Array(digest).slice(0, 1));
}

/** Unified expiry rule matching server and SDKs: expired when expiresAt <= now. */
export function isWithinActiveWindow(nbf: number, exp: number, now: number, maxSkew: number): boolean {
  return nbf <= now + maxSkew && !(exp + maxSkew <= now);
}

async function verifyEd25519(rawPub32: Uint8Array, message: Uint8Array, sig64: Uint8Array): Promise<boolean> {
  if (rawPub32.byteLength !== 32 || sig64.byteLength !== 64) return false;
  const key = await crypto.subtle.importKey("raw", rawPub32, { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, sig64, message);
}

async function computeDeviceKeyId(rawPub32: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", rawPub32);
  return "dk_" + hexEncode(new Uint8Array(d).slice(0, 12));
}

function jsonErr(status: number, error: string): Response {
  return new Response(JSON.stringify({ error }), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      return new Response(JSON.stringify({ status: "ok", component: "qiling-artifact-gate" }), { headers: { "content-type": "application/json" } });
    }
    if (url.pathname.startsWith("/backups/")) {
      return handleBackupIngest(request, url, env);
    }
    if (url.pathname.startsWith("/protected/")) {
      return handleProtectedDownload(request, url, env);
    }
    return jsonErr(404, "not_found");
  },
};

async function handleProtectedDownload(request: Request, url: URL, env: Env): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") return jsonErr(405, "method_not_allowed");

  // Fail-closed by default — signing keys MUST be configured
  const grantHeader = request.headers.get("X-QG-Grant");
  const devPubB64 = request.headers.get("X-QG-Device-Pub");
  const tsHeader = request.headers.get("X-QG-Timestamp");
  const nonceHeader = request.headers.get("X-QG-Nonce");
  const popSigB64 = request.headers.get("X-QG-Signature");
  if (!grantHeader || !devPubB64 || !tsHeader || !nonceHeader || !popSigB64) {
    return jsonErr(401, "missing_grant_or_device_pop_headers");
  }

  let keyMap: Record<string, string>;
  try { keyMap = JSON.parse(env.SIGNING_PUBLIC_KEYS_JSON || "{}"); } catch { return jsonErr(503, "signing_keys_misconfigured"); }

  let envObj: SignedEnvelope;
  try { envObj = JSON.parse(new TextDecoder().decode(base64UrlDecode(grantHeader))); } catch { return jsonErr(401, "malformed_grant_envelope"); }

  const issuerPubB64 = keyMap[envObj.key_id];
  if (!issuerPubB64 || envObj.algorithm !== "Ed25519") return jsonErr(401, "unknown_signing_key");

  const signingInput = textEnc.encode(`${envObj.algorithm}.${envObj.key_id}.${envObj.payload_base64_url}`);
  const grantSigOk = await verifyEd25519(base64UrlDecode(issuerPubB64), signingInput, base64UrlDecode(envObj.signature_base64_url));
  if (!grantSigOk) return jsonErr(401, "invalid_grant_signature");

  const grant = JSON.parse(new TextDecoder().decode(base64UrlDecode(envObj.payload_base64_url))) as ArtifactGrantPayload;
  const now = Math.floor(Date.now() / 1000);
  const maxSkew = Math.max(0, Math.min(300, Number(env.MAX_CLOCK_SKEW_SECONDS ?? "60")));
  if (!isWithinActiveWindow(grant.not_before_unix, grant.expires_at_unix, now, maxSkew)) {
    return jsonErr(403, "grant_outside_active_window");
  }

  const reqPath = decodeURIComponent(url.pathname.slice("/protected/".length));
  if (!reqPath || reqPath.includes("..") || !constantTimeEqual(reqPath, grant.artifact_path)) {
    return jsonErr(403, "artifact_path_mismatch");
  }

  // Per-request Ed25519 device PoP check (no bearer-only grants!)
  const ts = Number(tsHeader);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > maxSkew) return jsonErr(401, "pop_timestamp_out_of_window");
  const devPub = base64UrlDecode(devPubB64);
  if (devPub.byteLength !== 32) return jsonErr(401, "invalid_device_public_key");
  const devKeyId = await computeDeviceKeyId(devPub);
  if (!constantTimeEqual(devKeyId, grant.device_key_id)) return jsonErr(403, "device_key_mismatch");

  const popMsg = canonicalEncode(["qg-edge-pop-v2", request.method, reqPath, grant.token_id, devKeyId, String(ts), nonceHeader]);
  const popOk = await verifyEd25519(devPub, popMsg, base64UrlDecode(popSigB64));
  if (!popOk) return jsonErr(401, "invalid_device_pop_signature");

  // Fetch metadata FIRST so 404/416 NEVER consume a one-shot grant!
  const head = await env.ARTIFACTS.head(reqPath);
  if (!head) return jsonErr(404, "artifact_not_found");

  // Verify stored object SHA-256 matches grant's manifest hash
  const storedSha = (head.checksums.sha256 ? hexEncode(head.checksums.sha256) : head.customMetadata?.sha256 ?? "").toLowerCase();
  if (!storedSha || !constantTimeEqual(storedSha, grant.artifact_sha256_hex.toLowerCase())) {
    return jsonErr(409, "artifact_digest_mismatch");
  }

  if (request.method === "HEAD") {
    return new Response(null, {
      status: 200,
      headers: { "content-length": String(head.size), "accept-ranges": "bytes", "x-qg-sha256": storedSha, "cache-control": "no-store" },
    });
  }

  const rangeHdr = request.headers.get("range");
  const obj = await env.ARTIFACTS.get(reqPath, rangeHdr ? { range: request.headers } : undefined);
  if (!obj) return jsonErr(404, "artifact_not_found");

  // Validate Range satisfiability before consuming one-shot token
  if (rangeHdr && obj.range && "offset" in obj.range && obj.range.offset >= head.size) {
    return jsonErr(416, "range_not_satisfiable");
  }

  // Only reserve/consume one-shot grant after validating 200/206 object existence & digest.
  // Resumable Range downloads bind token to the same device_key_id until expiry instead of burning on chunk #1.
  if (grant.one_shot) {
    const shard = await computeShardHex(grant.token_id);
    const stub = env.GRANT_LEDGER.get(env.GRANT_LEDGER.idFromName(shard));
    const isRange = Boolean(rangeHdr);
    const claim = await stub.fetch("https://ledger.internal/claim", {
      method: "POST",
      body: JSON.stringify({
        token_id: grant.token_id,
        device_key_id: devKeyId,
        expires_at_unix: grant.expires_at_unix,
        resumable_range: isRange,
      }),
    });
    if (!claim.ok) return jsonErr(409, "grant_already_consumed");
  }

  const headers = new Headers();
  obj.writeHttpMetadata(headers);
  headers.set("accept-ranges", "bytes");
  headers.set("x-qg-sha256", storedSha);
  headers.set("cache-control", "no-store");
  const status = rangeHdr ? 206 : 200;
  return new Response(obj.body, { status, headers });
}

/** Streaming backup ingest with constant-time secret check and no-overwrite protection. */
async function handleBackupIngest(request: Request, url: URL, env: Env): Promise<Response> {
  if (request.method !== "PUT") return jsonErr(405, "method_not_allowed");
  if (!env.BACKUPS || !env.BACKUP_INGEST_SECRET) return jsonErr(503, "backup_ingest_disabled");

  const auth = request.headers.get("authorization") ?? "";
  const presented = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!constantTimeEqual(presented, env.BACKUP_INGEST_SECRET)) return jsonErr(401, "unauthorized");

  const key = decodeURIComponent(url.pathname.slice("/backups/".length));
  if (!key || key.includes("..") || !/^[a-zA-Z0-9._/-]+$/.test(key)) return jsonErr(400, "invalid_backup_key");

  // Never silently overwrite an existing immutable backup!
  const existing = await env.BACKUPS.head(key);
  if (existing) return jsonErr(409, "backup_already_exists");

  if (!request.body) return jsonErr(400, "empty_body");
  // Stream directly into R2 without buffering 64 MiB inside Worker RAM
  await env.BACKUPS.put(key, request.body, {
    onlyIf: { etagDoesNotMatch: "*" },
    httpMetadata: { contentType: request.headers.get("content-type") ?? "application/octet-stream" },
  });
  return new Response(JSON.stringify({ stored: true, key }), { status: 201, headers: { "content-type": "application/json" } });
}

export class GrantLedgerDO {
  private readonly state: DurableObjectState;
  constructor(state: DurableObjectState) { this.state = state; }

  async fetch(request: Request): Promise<Response> {
    const body = (await request.json()) as { token_id: string; device_key_id: string; expires_at_unix: number; resumable_range: boolean };
    const now = Math.floor(Date.now() / 1000);
    const existing = await this.state.storage.get<{ device: string; exp: number; finalized: boolean }>(body.token_id);

    if (existing && existing.exp > now) {
      if (existing.finalized) return new Response("consumed", { status: 409 });
      if (body.resumable_range && constantTimeEqual(existing.device, body.device_key_id)) {
        return new Response("resumed", { status: 200 });
      }
      return new Response("consumed", { status: 409 });
    }

    await this.state.storage.put(body.token_id, {
      device: body.device_key_id,
      exp: body.expires_at_unix,
      finalized: !body.resumable_range,
    });
    return new Response("claimed", { status: 200 });
  }
}
