// QilingGate TypeScript SDK (zero dependencies, WebCrypto Ed25519, Apache-2.0)

export interface SignedEnvelope {
  algorithm: string;
  key_id: string;
  payload_base64_url: string;
  signature_base64_url: string;
}

export interface LeaseResponse {
  lease_id: string;
  device_key_id: string;
  envelope: SignedEnvelope;
  refresh_token: string | null;
  idempotent_replay: boolean;
  server_unix: number;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(text: string): Uint8Array {
  const pad = text.length % 4 === 0 ? "" : "=".repeat(4 - (text.length % 4));
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Unified expiry rule matching Server, Edge, C++, and Python SDKs. */
export function isExpired(expiresAtUnix: number, nowUnix: number): boolean {
  return expiresAtUnix <= nowUnix;
}

export function normalizeLicenseKey(raw: string): string {
  return raw.trim().replace(/[-\s]/g, "").toUpperCase();
}

/** Unambiguous length-prefixed framing: "<utf8ByteLen>:<utf8Bytes>\n". */
export function canonicalEncode(fields: string[]): Uint8Array {
  const parts = fields.map((f) => {
    const body = enc.encode(f);
    const hdr = enc.encode(`${body.byteLength}:`);
    const buf = new Uint8Array(hdr.byteLength + body.byteLength + 1);
    buf.set(hdr, 0);
    buf.set(body, hdr.byteLength);
    buf[buf.byteLength - 1] = 0x0a;
    return buf;
  });
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { merged.set(p, off); off += p.byteLength; }
  return merged;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", bytes);
  return hexEncode(new Uint8Array(d));
}

export async function generateDeviceIdentity(): Promise<{
  keyPair: CryptoKeyPair;
  publicKeyBase64Url: string;
  deviceKeyId: string;
}> {
  const keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", rawPub));
  return {
    keyPair,
    publicKeyBase64Url: base64UrlEncode(rawPub),
    deviceKeyId: "dk_" + hexEncode(digest.slice(0, 12)),
  };
}

export class QilingGateClient {
  private readonly baseUrl: string;
  private readonly tenant: string;
  private clockOffsetSeconds = 0;

  constructor(baseUrl: string, tenant = "default") {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.tenant = tenant.trim().toLowerCase();
  }

  get serverClockOffsetSeconds(): number {
    return this.clockOffsetSeconds;
  }

  private syncedUnixNow(): number {
    return Math.floor(Date.now() / 1000) + this.clockOffsetSeconds;
  }

  private async postJson<T>(path: string, body: unknown): Promise<T> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok) throw new Error(String(data.error ?? `HTTP ${res.status}`));
    return data as T;
  }

  async issueChallenge(purpose: string, deviceKeyId?: string): Promise<{ challenge_id: string; nonce: string; server_unix: number }> {
    const localBefore = Math.floor(Date.now() / 1000);
    const ch = await this.postJson<{ challenge_id: string; nonce: string; server_unix: number }>("/v2/challenges", {
      tenant: this.tenant,
      purpose,
      device_key_id: deviceKeyId ?? null,
    });
    this.clockOffsetSeconds = ch.server_unix - localBefore;
    return ch;
  }

  private async signPop(
    purpose: string,
    challengeId: string,
    nonce: string,
    deviceKeyId: string,
    privateKey: CryptoKey,
    bodyFields: string[],
  ): Promise<{ timestamp: number; signature: string }> {
    const ts = this.syncedUnixNow();
    const digest = await sha256Hex(canonicalEncode(bodyFields));
    const msg = canonicalEncode(["qg-pop-v2", purpose, this.tenant, challengeId, nonce, deviceKeyId, String(ts), digest]);
    const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, msg));
    return { timestamp: ts, signature: base64UrlEncode(sig) };
  }

  async activate(params: {
    productCode: string;
    licenseKey: string;
    clientBuild?: string;
    fingerprintLabel?: string;
    device: { keyPair: CryptoKeyPair; publicKeyBase64Url: string; deviceKeyId: string };
  }): Promise<LeaseResponse> {
    const prod = params.productCode.trim().toLowerCase();
    const build = (params.clientBuild ?? "").trim();
    const fp = (params.fingerprintLabel ?? "").trim();
    const ch = await this.issueChallenge("activate", params.device.deviceKeyId);
    const pop = await this.signPop("activate", ch.challenge_id, ch.nonce, params.device.deviceKeyId, params.device.keyPair.privateKey, [
      prod,
      normalizeLicenseKey(params.licenseKey),
      build,
      fp,
    ]);
    return this.postJson<LeaseResponse>("/v2/leases/activate", {
      tenant: this.tenant,
      product_code: prod,
      license_key: params.licenseKey,
      client_build: build,
      fingerprint_label: fp,
      challenge_id: ch.challenge_id,
      nonce: ch.nonce,
      device_public_key: params.device.publicKeyBase64Url,
      timestamp_unix: pop.timestamp,
      signature: pop.signature,
    });
  }

  async renew(params: {
    leaseId: string;
    refreshToken: string;
    clientBuild?: string;
    device: { keyPair: CryptoKeyPair; publicKeyBase64Url: string; deviceKeyId: string };
  }): Promise<LeaseResponse> {
    const build = (params.clientBuild ?? "").trim();
    const ch = await this.issueChallenge("renew", params.device.deviceKeyId);
    const pop = await this.signPop("renew", ch.challenge_id, ch.nonce, params.device.deviceKeyId, params.device.keyPair.privateKey, [
      params.leaseId.trim(),
      params.refreshToken,
      build,
    ]);
    return this.postJson<LeaseResponse>("/v2/leases/renew", {
      tenant: this.tenant,
      lease_id: params.leaseId.trim(),
      refresh_token: params.refreshToken,
      client_build: build,
      challenge_id: ch.challenge_id,
      nonce: ch.nonce,
      device_public_key: params.device.publicKeyBase64Url,
      timestamp_unix: pop.timestamp,
      signature: pop.signature,
    });
  }

  static async verifyEnvelopeOffline<T = Record<string, unknown>>(
    envelope: SignedEnvelope,
    issuerPublicKeyBase64Url: string,
    maxClockSkewSeconds = 60,
    nowUnix = Math.floor(Date.now() / 1000),
  ): Promise<{ valid: boolean; payload?: T; error?: string }> {
    if (envelope.algorithm !== "Ed25519") return { valid: false, error: "unsupported_algorithm" };
    const pubKey = await crypto.subtle.importKey("raw", base64UrlDecode(issuerPublicKeyBase64Url), { name: "Ed25519" }, false, ["verify"]);
    const input = enc.encode(`${envelope.algorithm}.${envelope.key_id}.${envelope.payload_base64_url}`);
    const ok = await crypto.subtle.verify("Ed25519", pubKey, base64UrlDecode(envelope.signature_base64_url), input);
    if (!ok) return { valid: false, error: "invalid_signature" };
    const payload = JSON.parse(dec.decode(base64UrlDecode(envelope.payload_base64_url))) as T & { not_before_unix: number; expires_at_unix: number };
    if (payload.not_before_unix > nowUnix + maxClockSkewSeconds || isExpired(payload.expires_at_unix + maxClockSkewSeconds, nowUnix)) {
      return { valid: false, payload, error: "outside_active_window" };
    }
    return { valid: true, payload };
  }
}
