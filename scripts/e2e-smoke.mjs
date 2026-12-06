// Live HTTP end-to-end smoke suite for QilingGate v0.2.0+ (Node 22+, zero external deps).
import crypto from 'node:crypto';
import { QilingGateClient, generateDeviceIdentity } from '../sdks/typescript/src/index.ts';

const baseUrl = (process.env.QILING_E2E_URL || 'http://127.0.0.1:18741').replace(/\/+$/, '');
const adminUser = process.env.QILING_ADMIN_USER || 'admin';
const adminPassword = process.env.QILING_ADMIN_PASSWORD || '';
const metricsToken = process.env.QILING_METRICS_TOKEN || '';
const stripeSecret = process.env.QILING_STRIPE_WEBHOOK_SECRET || '';
const provisionSecret = process.env.QILING_PROVISION_WEBHOOK_SECRET || '';
const checkRateLimit = process.env.QILING_E2E_CHECK_RATELIMIT === '1';

function assert(cond, msg) {
  if (!cond) throw new Error(`E2E assertion failed: ${msg}`);
}

function extractCookie(res) {
  const cookies = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : [res.headers.get('set-cookie')].filter(Boolean);
  for (const c of cookies) {
    if (c.startsWith('qg_admin=')) return c.split(';', 1)[0];
  }
  return null;
}

async function reqJson(path, opts = {}) {
  const res = await fetch(`${baseUrl}${path}`, opts);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  return { status: res.status, headers: res.headers, data, text, res };
}

async function waitHealthy() {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await reqJson('/healthz');
      if (r.status === 200 && r.data?.status === 'ok') return r.data;
    } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Server did not become healthy at ${baseUrl}/healthz`);
}

async function login(username, password) {
  const r = await reqJson('/admin/api/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  assert(r.status === 200, `login(${username}) expected 200, got ${r.status}: ${r.text}`);
  const cookie = extractCookie(r.res);
  assert(cookie, `login(${username}) missing qg_admin cookie`);
  return { cookie, csrf: r.data.csrf_token, role: r.data.role };
}

function adminCall(session, path, method = 'GET', body = undefined, includeCsrf = true) {
  const headers = { cookie: session.cookie };
  if (includeCsrf && method !== 'GET') headers['x-qg-csrf'] = session.csrf;
  if (body !== undefined) headers['content-type'] = 'application/json';
  return reqJson(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
}

async function main() {
  assert(adminPassword.length >= 8, 'QILING_ADMIN_PASSWORD env var is required');

  // 1. Health, interactive /docs, and OpenAPI 3.1
  const health = await waitHealthy();
  const expectedVer = process.env.QILING_EXPECTED_VERSION || '0.2.1';
  assert(health.version === expectedVer, `expected version ${expectedVer}, got ${health.version}`);
  const docs = await reqJson('/docs');
  assert(docs.status === 200 && docs.text.includes('QilingGate API Reference'), 'GET /docs failed');
  const openapi = await reqJson('/openapi/v1.json');
  assert(openapi.status === 200 && openapi.data?.info?.version === expectedVer, 'OpenAPI version mismatch');
  const rootHtml = await reqJson('/');
  assert(rootHtml.status === 200 && rootHtml.text.includes(`v${expectedVer}`), 'Web console index.html failed');

  // 2. Metrics bearer guard
  if (metricsToken) {
    const unauth = await reqJson('/metrics');
    assert(unauth.status === 401, `GET /metrics without token expected 401, got ${unauth.status}`);
    const wrong = await reqJson('/metrics', { headers: { authorization: 'Bearer wrong-token' } });
    assert(wrong.status === 401, `GET /metrics with wrong token expected 401, got ${wrong.status}`);
  }

  // 3. Owner login + CSRF guard + Product create & inline PUT update
  const owner = await login(adminUser, adminPassword);
  assert(owner.role === 'owner', `expected owner role, got ${owner.role}`);

  const noCsrf = await adminCall(owner, '/admin/api/products', 'POST', { code: 'bad', name: 'Bad' }, false);
  assert(noCsrf.status === 403 && noCsrf.data.error === 'csrf_token_invalid', `missing CSRF expected 403, got ${noCsrf.status}`);

  const prodCode = `e2e-${Date.now().toString(36)}`;
  const pCreate = await adminCall(owner, '/admin/api/products', 'POST', {
    code: prodCode,
    name: 'E2E App',
    default_max_seats: 2,
    default_lease_ttl_seconds: 600,
    default_grace_seconds: 60,
    accepted_builds: ['1.0.0'],
    require_build_allowlist: true,
  });
  assert(pCreate.status === 201, `create product expected 201, got ${pCreate.status}: ${pCreate.text}`);
  const productId = pCreate.data.id;

  const pUpdate = await adminCall(owner, `/admin/api/products/${productId}`, 'PUT', {
    name: 'E2E App Updated',
    default_max_seats: 3,
    default_lease_ttl_seconds: 900,
    default_grace_seconds: 120,
    accepted_builds: ['1.0.0', '2.0.0'],
    require_build_allowlist: true,
  });
  assert(pUpdate.status === 200 && pUpdate.data.default_max_seats === 3, `PUT product failed: ${pUpdate.status}`);

  // 4. Multi-Admin RBAC check (owner creates auditor -> auditor gets 403 on write -> owner blocks self-delete -> deletes auditor)
  const auditorUser = `aud_${Date.now().toString(36)}`;
  const auditorPass = 'AuditorCheck2026!';
  const uCreate = await adminCall(owner, '/admin/api/users', 'POST', {
    username: auditorUser,
    password: auditorPass,
    role: 'auditor',
  });
  assert(uCreate.status === 201 && uCreate.data.role === 'auditor', `create auditor failed: ${uCreate.status}: ${uCreate.text}`);
  const auditorId = uCreate.data.id;

  const uList = await adminCall(owner, '/admin/api/users');
  assert(uList.status === 200, `list users failed: ${uList.status}`);
  const selfUser = uList.data.items.find((u) => u.is_self);
  assert(selfUser, 'self user flag missing');
  const selfDel = await adminCall(owner, `/admin/api/users/${selfUser.id}`, 'DELETE');
  assert(selfDel.status === 400 && selfDel.data.error === 'cannot_delete_current_admin', `self delete expected 400, got ${selfDel.status}`);

  const auditor = await login(auditorUser, auditorPass);
  const audRead = await adminCall(auditor, '/admin/api/dashboard');
  assert(audRead.status === 200, `auditor dashboard read expected 200, got ${audRead.status}`);
  const audWrite = await adminCall(auditor, '/admin/api/products', 'POST', { code: 'nope', name: 'Nope' });
  assert(audWrite.status === 403 && audWrite.data.error === 'insufficient_role', `auditor write expected 403 insufficient_role, got ${audWrite.status}: ${audWrite.text}`);
  const audUsers = await adminCall(auditor, '/admin/api/users');
  assert(audUsers.status === 403, `auditor list users expected 403, got ${audUsers.status}`);

  const uDel = await adminCall(owner, `/admin/api/users/${auditorId}`, 'DELETE');
  assert(uDel.status === 200 && uDel.data.deleted === true, `delete auditor failed: ${uDel.status}`);

  // 5. Issue license + TypeScript SDK activate / renew / offline verify
  const licRes = await adminCall(owner, '/admin/api/licenses', 'POST', {
    product_id: productId,
    count: 1,
    label: 'sdk-e2e',
    duration_days: 30,
  });
  assert(licRes.status === 201 && licRes.data.items.length === 1, `issue license failed: ${licRes.status}`);
  const plainKey = licRes.data.items[0].license_key;

  const sdk = new QilingGateClient(baseUrl, 'default');
  const device = await generateDeviceIdentity();
  const lease1 = await sdk.activate({
    productCode: prodCode,
    licenseKey: plainKey,
    clientBuild: '2.0.0',
    fingerprintLabel: 'ci-runner',
    device,
  });
  assert(lease1.lease_id && lease1.refresh_token && lease1.envelope, 'SDK activate response incomplete');

  const lease2 = await sdk.renew({
    leaseId: lease1.lease_id,
    refreshToken: lease1.refresh_token,
    clientBuild: '2.0.0',
    device,
  });
  assert(lease2.refresh_token !== lease1.refresh_token, 'SDK renew did not rotate refresh token');

  const jwks = await reqJson('/v2/jwks');
  const pubKey = jwks.data.keys.find((k) => k.kid === lease2.envelope.key_id)?.x;
  assert(pubKey, 'active JWKS key missing');
  const offlineSdk = await QilingGateClient.verifyEnvelopeOffline(lease2.envelope, pubKey);
  assert(offlineSdk.valid === true, `SDK verifyEnvelopeOffline failed: ${offlineSdk.error}`);

  const offlineApi = await reqJson('/v2/leases/verify-offline', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ envelope: lease2.envelope }),
  });
  assert(offlineApi.status === 200 && offlineApi.data.valid === true, 'POST /v2/leases/verify-offline failed');

  // 6. Native Stripe webhook adapter (bad sig -> 401, checkout.session.completed -> issue, charge.refunded -> revoke)
  if (stripeSecret) {
    const badStripe = await reqJson('/v2/hooks/stripe', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': 't=1,v1=deadbeef' },
      body: '{}',
    });
    assert(badStripe.status === 401, `bad Stripe sig expected 401, got ${badStripe.status}`);

    const signStripe = (payload) => {
      const ts = Math.floor(Date.now() / 1000);
      const mac = crypto.createHmac('sha256', stripeSecret).update(`${ts}.${payload}`, 'utf8').digest('hex');
      return `t=${ts},v1=0000000000000000000000000000000000000000000000000000000000000000,v1=${mac}`;
    };

    const checkoutBody = JSON.stringify({
      id: 'evt_e2e_checkout_1',
      type: 'checkout.session.completed',
      data: { object: { metadata: { product_code: prodCode, duration_days: '14', label: 'stripe-e2e' } } },
    });
    const issued = await reqJson('/v2/hooks/stripe', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': signStripe(checkoutBody) },
      body: checkoutBody,
    });
    assert(issued.status === 200 && issued.data.action === 'issued' && issued.data.license_id, `Stripe issue failed: ${issued.status}: ${issued.text}`);

    const refundBody = JSON.stringify({
      id: 'evt_e2e_refund_1',
      type: 'charge.refunded',
      data: { object: { metadata: { license_id: issued.data.license_id } } },
    });
    const revoked = await reqJson('/v2/hooks/stripe', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': signStripe(refundBody) },
      body: refundBody,
    });
    assert(revoked.status === 200 && revoked.data.action === 'revoked', `Stripe refund revoke failed: ${revoked.status}: ${revoked.text}`);
  }

  // 7. Generic inbound provision webhook
  if (provisionSecret) {
    const ts = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({ action: 'issue', product_code: prodCode, duration_days: 7, label: 'generic-e2e' });
    const sig = 'sha256=' + crypto.createHmac('sha256', provisionSecret).update(`${ts}.${body}`, 'utf8').digest('hex');
    const prov = await reqJson('/v2/hooks/provision', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-qg-timestamp': String(ts), 'x-qg-signature': sig },
      body,
    });
    assert(prov.status === 200 && prov.data.license_key, `generic provision webhook failed: ${prov.status}: ${prov.text}`);
  }

  // 8. Key rotation, webhook delivery logs route, and SHA-256 audit chain integrity
  const rot = await adminCall(owner, '/admin/api/keys/rotate', 'POST');
  assert(rot.status === 200 && rot.data.key_id !== health.active_key_id, `key rotate failed: ${rot.status}`);

  const deliv = await adminCall(owner, '/admin/api/webhooks/deliveries');
  assert(deliv.status === 200 && Array.isArray(deliv.data.items), 'webhook deliveries list failed');

  const audit = await adminCall(owner, '/admin/api/audit/verify');
  assert(audit.status === 200 && audit.data.valid === true && audit.data.checked_entries >= 5, `audit verify failed: ${audit.text}`);

  // 9. Prometheus /metrics content & counters
  const metricsHeaders = metricsToken ? { authorization: `Bearer ${metricsToken}` } : {};
  const m = await reqJson('/metrics', { headers: metricsHeaders });
  assert(m.status === 200 && m.text.includes('qiling_build_info') && m.text.includes(`version="${expectedVer}"`), 'Prometheus /metrics build info missing');
  assert(/qiling_activations_total\{outcome="ok"\} [1-9]/.test(m.text), 'expected ok activations counter >= 1');
  assert(/qiling_renewals_total\{outcome="ok"\} [1-9]/.test(m.text), 'expected ok renewals counter >= 1');
  if (stripeSecret) {
    assert(/qiling_webhooks_inbound_total\{provider="stripe",outcome="ok"\} [2-9]/.test(m.text), 'expected stripe ok counter >= 2');
    assert(/qiling_webhooks_inbound_total\{provider="stripe",outcome="denied"\} [1-9]/.test(m.text), 'expected stripe denied counter >= 1');
  }
  if (provisionSecret) {
    assert(/qiling_webhooks_inbound_total\{provider="generic",outcome="ok"\} [1-9]/.test(m.text), 'expected generic webhook ok counter >= 1');
  }

  // 10. Optional auth rate-limit 429 check (run last so earlier login calls are unaffected)
  if (checkRateLimit) {
    let saw429 = false;
    for (let i = 0; i < 40; i++) {
      const r = await reqJson('/admin/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'nobody', password: 'wrong-password' }),
      });
      if (r.status === 429 && r.data?.error === 'rate_limit_exceeded') {
        saw429 = true;
        break;
      }
    }
    assert(saw429, 'expected HTTP 429 rate_limit_exceeded on auth burst');
    const mAfter = await reqJson('/metrics', { headers: metricsHeaders });
    assert(/qiling_rate_limited_total [1-9]/.test(mAfter.text), 'expected qiling_rate_limited_total >= 1');
  }

  console.log(JSON.stringify({
    status: 'E2E_PASS',
    version: health.version,
    storage: health.storage,
    audit_entries: audit.data.checked_entries,
    rotated_kid: rot.data.key_id,
    rate_limit_checked: checkRateLimit,
    stripe_checked: Boolean(stripeSecret),
    provision_checked: Boolean(provisionSecret),
  }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
