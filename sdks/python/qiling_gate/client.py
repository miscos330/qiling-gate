"""QilingGate Python 3.10+ SDK (Apache-2.0)."""
from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def is_expired(expires_at_unix: int, now_unix: int) -> bool:
    """Unified expiry boundary matching Server, Edge, C++, and TypeScript SDKs."""
    return expires_at_unix <= now_unix


def is_active_window(not_before_unix: int, expires_at_unix: int, now_unix: int, max_skew: int = 60) -> bool:
    return not_before_unix <= now_unix + max_skew and not is_expired(expires_at_unix + max_skew, now_unix)


def normalize_license_key(raw: str) -> str:
    return "".join(ch.upper() for ch in raw.strip() if ch not in ("-", " ", "\t", "\r", "\n"))


def canonical_encode(fields: list[str] | tuple[str, ...]) -> bytes:
    """Length-prefixed canonical framing: '<utf8_byte_len>:<utf8_bytes>\\n'."""
    parts: list[bytes] = []
    for f in fields:
        b = (f or "").encode("utf-8")
        parts.append(f"{len(b)}:".encode("ascii") + b + b"\n")
    return b"".join(parts)


def compute_device_key_id(raw_ed25519_pub32: bytes) -> str:
    if len(raw_ed25519_pub32) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes.")
    return "dk_" + hashlib.sha256(raw_ed25519_pub32).hexdigest()[:24]


def compute_shard_hex(token_id: str) -> str:
    """Balanced 256-way shard hex matching Server and Edge Worker."""
    return hashlib.sha256(token_id.encode("utf-8")).hexdigest()[:2]


def build_device_proof_message(
    purpose: str,
    tenant_slug: str,
    challenge_id: str,
    nonce_b64u: str,
    device_key_id: str,
    timestamp_unix: int,
    body_sha256_hex: str,
) -> bytes:
    return canonical_encode([
        "qg-pop-v2",
        purpose,
        tenant_slug.lower(),
        challenge_id,
        nonce_b64u,
        device_key_id,
        str(timestamp_unix),
        body_sha256_hex.lower(),
    ])


@dataclass
class ClockSync:
    offset_seconds: int = 0
    synced: bool = False

    def observe(self, server_unix: int, local_unix: int | None = None) -> None:
        now = int(time.time()) if local_unix is None else local_unix
        self.offset_seconds = server_unix - now
        self.synced = True

    def now_unix(self, local_unix: int | None = None) -> int:
        now = int(time.time()) if local_unix is None else local_unix
        return now + self.offset_seconds


class QilingGateClient:
    """Protocol v2 HTTP client. Pass any Ed25519 sign callback: (message: bytes) -> sig64: bytes."""

    def __init__(self, base_url: str, tenant: str = "default", timeout_seconds: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant = tenant.strip().lower()
        self.timeout_seconds = timeout_seconds
        self.clock = ClockSync()

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"QilingGate HTTP {exc.code}: {body}") from exc

    def issue_challenge(self, purpose: str, device_key_id: str | None = None) -> dict[str, Any]:
        local_before = int(time.time())
        ch = self._post("/v2/challenges", {"tenant": self.tenant, "purpose": purpose, "device_key_id": device_key_id})
        self.clock.observe(int(ch["server_unix"]), local_before)
        return ch

    def activate(
        self,
        product_code: str,
        license_key: str,
        raw_public_key_32: bytes,
        sign_fn: Callable[[bytes], bytes],
        client_build: str = "",
        fingerprint_label: str = "",
    ) -> dict[str, Any]:
        dk = compute_device_key_id(raw_public_key_32)
        prod = product_code.strip().lower()
        ch = self.issue_challenge("activate", dk)
        ts = self.clock.now_unix()
        body_hash = hashlib.sha256(canonical_encode([prod, normalize_license_key(license_key), client_build.strip(), fingerprint_label.strip()])).hexdigest()
        msg = build_device_proof_message("activate", self.tenant, ch["challenge_id"], ch["nonce"], dk, ts, body_hash)
        sig = sign_fn(msg)
        return self._post("/v2/leases/activate", {
            "tenant": self.tenant,
            "product_code": prod,
            "license_key": license_key,
            "client_build": client_build.strip(),
            "fingerprint_label": fingerprint_label.strip(),
            "challenge_id": ch["challenge_id"],
            "nonce": ch["nonce"],
            "device_public_key": b64u_encode(raw_public_key_32),
            "timestamp_unix": ts,
            "signature": b64u_encode(sig),
        })
