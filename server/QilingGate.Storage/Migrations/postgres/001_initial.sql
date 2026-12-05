-- QilingGate unified linear schema migration 001 (PostgreSQL 15+)
-- Note: deliberately omits NTP-hostile `consumed_at >= issued_at` constraints.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  created_at_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  default_max_seats INTEGER NOT NULL DEFAULT 1,
  default_lease_ttl_seconds INTEGER NOT NULL DEFAULT 3600,
  default_grace_seconds INTEGER NOT NULL DEFAULT 300,
  accepted_builds_json TEXT NOT NULL DEFAULT '[]',
  require_build_allowlist BOOLEAN NOT NULL DEFAULT FALSE,
  created_at_unix BIGINT NOT NULL,
  updated_at_unix BIGINT NOT NULL,
  UNIQUE(tenant_id, code)
);

CREATE TABLE IF NOT EXISTS licenses (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  key_hash_hex TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  status SMALLINT NOT NULL DEFAULT 0,
  max_seats INTEGER NOT NULL DEFAULT 1,
  lease_ttl_seconds INTEGER NOT NULL DEFAULT 3600,
  grace_seconds INTEGER NOT NULL DEFAULT 300,
  session_epoch BIGINT NOT NULL DEFAULT 1,
  expires_at_unix BIGINT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at_unix BIGINT NOT NULL,
  updated_at_unix BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_licenses_tenant_product ON licenses(tenant_id, product_id);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  device_key_id TEXT NOT NULL,
  public_key_b64u TEXT NOT NULL,
  fingerprint_label TEXT NOT NULL DEFAULT '',
  status SMALLINT NOT NULL DEFAULT 0,
  first_seen_at_unix BIGINT NOT NULL,
  last_seen_at_unix BIGINT NOT NULL,
  updated_at_unix BIGINT NOT NULL,
  UNIQUE(license_id, device_key_id)
);
CREATE INDEX IF NOT EXISTS idx_devices_tenant ON devices(tenant_id, license_id);

CREATE TABLE IF NOT EXISTS lease_sessions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  device_key_id TEXT NOT NULL,
  session_epoch BIGINT NOT NULL,
  status SMALLINT NOT NULL DEFAULT 0,
  refresh_token_hash_hex TEXT NOT NULL UNIQUE,
  prev_refresh_token_hash_hex TEXT NULL,
  prev_refresh_grace_until_unix BIGINT NULL,
  cached_lease_envelope_json TEXT NULL,
  issued_at_unix BIGINT NOT NULL,
  not_before_unix BIGINT NOT NULL,
  expires_at_unix BIGINT NOT NULL,
  grace_seconds INTEGER NOT NULL DEFAULT 300,
  client_build TEXT NOT NULL DEFAULT '',
  updated_at_unix BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_license_active ON lease_sessions(license_id, status, expires_at_unix);
CREATE INDEX IF NOT EXISTS idx_sessions_prev_refresh ON lease_sessions(prev_refresh_token_hash_hex) WHERE prev_refresh_token_hash_hex IS NOT NULL;

CREATE TABLE IF NOT EXISTS challenges (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  nonce_b64u TEXT NOT NULL,
  expected_device_key_id TEXT NULL,
  issued_at_unix BIGINT NOT NULL,
  expires_at_unix BIGINT NOT NULL,
  consumed_at_unix BIGINT NULL
);
CREATE INDEX IF NOT EXISTS idx_challenges_expires ON challenges(expires_at_unix);

CREATE TABLE IF NOT EXISTS admin_users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner',
  created_at_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
  username TEXT NOT NULL,
  role TEXT NOT NULL,
  token_hash_hex TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  issued_at_unix BIGINT NOT NULL,
  expires_at_unix BIGINT NOT NULL,
  step_up_expires_at_unix BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at_unix);

CREATE TABLE IF NOT EXISTS webhooks (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  signing_secret TEXT NOT NULL,
  events_json TEXT NOT NULL DEFAULT '["*"]',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at_unix BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  http_status INTEGER NOT NULL,
  succeeded BOOLEAN NOT NULL,
  error_message TEXT NULL,
  attempted_at_unix BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_tenant ON webhook_deliveries(tenant_id, attempted_at_unix DESC);

CREATE TABLE IF NOT EXISTS audit_log (
  sequence BIGINT NOT NULL,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  actor_kind TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  occurred_at_unix BIGINT NOT NULL,
  prev_hash_hex TEXT NOT NULL,
  entry_hash_hex TEXT NOT NULL,
  PRIMARY KEY (tenant_id, sequence)
);
