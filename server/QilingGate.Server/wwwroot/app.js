// QilingGate Admin Console — CSRF token stays strictly inside module memory (never localStorage).
let csrfToken = null;
let currentTab = 'overview';
let currentUser = null;
let darkMode = false;

const $ = (id) => document.getElementById(id);
const LIC_STATUS = ['Active', 'Suspended', 'Revoked', 'Expired'];
const DEV_STATUS = ['Active', 'Unbound', 'Banned'];

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtTs(u) {
  if (!u) return '—';
  return new Date(u * 1000).toLocaleString();
}
function showToast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 3200);
}

async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (opts.method && opts.method !== 'GET' && csrfToken) {
    headers['X-QG-CSRF'] = csrfToken;
  }
  const res = await fetch(path, { credentials: 'same-origin', ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 428 && data.error === 'step_up_required') {
    const ok = await promptStepUp();
    if (ok) return api(path, opts);
    throw new Error('Step-up authentication cancelled.');
  }
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function promptStepUp() {
  return new Promise((resolve) => {
    const dlg = $('stepup-dialog');
    $('stepup-pass').value = '';
    const onCancel = () => { cleanup(); dlg.close(); resolve(false); };
    const onSubmit = async (ev) => {
      ev.preventDefault();
      try {
        await api('/admin/api/auth/step-up', { method: 'POST', body: JSON.stringify({ password: $('stepup-pass').value }) });
        showToast('Step-up verified (10 min window).');
        cleanup(); dlg.close(); resolve(true);
      } catch (err) {
        showToast('Step-up failed: ' + err.message);
      }
    };
    function cleanup() {
      $('stepup-cancel').removeEventListener('click', onCancel);
      $('stepup-form').removeEventListener('submit', onSubmit);
    }
    $('stepup-cancel').addEventListener('click', onCancel);
    $('stepup-form').addEventListener('submit', onSubmit);
    dlg.showModal();
  });
}

const TAB_META = {
  overview: ['Overview', 'Live tenant telemetry and cryptographic signing status.'],
  products: ['Products', 'Single database source of truth for seats, lease TTL, and accepted builds.'],
  licenses: ['Licenses', 'HMAC-SHA256 hashed license keys with floating seats and session epochs.'],
  devices: ['Devices & Seats', 'Ed25519 device keys bound to licenses. Unbinding preserves sibling devices.'],
  keys: ['Signing Keys', 'Built-in Ed25519 keyring with zero-downtime rotation and TTL verification cache.'],
  webhooks: ['Webhooks', 'Provider-agnostic HMAC-SHA256 outbound notifications.'],
  audit: ['Audit Chain', 'Tamper-evident length-prefixed SHA-256 chain.'],
};

function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('hidden', p.id !== `tab-${tab}`));
  const [title, sub] = TAB_META[tab] || [tab, ''];
  $('page-title').textContent = title;
  $('page-sub').textContent = sub;
  loadTab(tab).catch((e) => showToast(e.message));
}

async function loadTab(tab) {
  if (tab === 'overview') {
    const d = await api('/admin/api/dashboard');
    const s = d.stats;
    $('kpi-grid').innerHTML = [
      ['Products', s.products],
      ['Active Licenses', s.active_licenses],
      ['Revoked / Suspended', s.revoked_or_suspended_licenses],
      ['Active Devices', s.active_devices],
      ['Live Sessions', s.active_sessions],
      ['Webhooks', s.enabled_webhooks],
      ['Audit Entries', s.audit_entries],
    ].map(([l, v]) => `<div class="kpi"><div class="label">${esc(l)}</div><div class="val">${esc(v)}</div></div>`).join('');
    $('runtime-kv').innerHTML = [
      ['Tenant', `${d.tenant?.name ?? '—'} (${d.tenant?.slug ?? '—'})`],
      ['Storage Adapter', d.storage],
      ['Signer Adapter', d.signer],
      ['Primary Key ID', d.active_key_id],
      ['Server Clock', fmtTs(d.server_unix)],
    ].map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join('');
  } else if (tab === 'products') {
    const d = await api('/admin/api/products');
    $('products-table').querySelector('tbody').innerHTML = d.items.map((p) => `
      <tr>
        <td><code>${esc(p.code)}</code></td>
        <td>${esc(p.name)}</td>
        <td>${esc(p.default_max_seats)}</td>
        <td>${esc(p.default_lease_ttl_seconds)}s / +${esc(p.default_grace_seconds)}s</td>
        <td>${p.require_build_allowlist ? `<code>${esc((p.accepted_builds || []).join(', ') || '(empty)')}</code>` : '<span class="muted">Any build</span>'}</td>
      </tr>`).join('') || '<tr><td colspan="5" class="muted">No products yet.</td></tr>';
  } else if (tab === 'licenses') {
    const [prods, lics] = await Promise.all([api('/admin/api/products'), api('/admin/api/licenses')]);
    $('l-product').innerHTML = prods.items.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.code)})</option>`).join('');
    $('licenses-table').querySelector('tbody').innerHTML = lics.items.map((l) => {
      const st = LIC_STATUS[l.status] ?? String(l.status);
      const cls = st === 'Active' ? 'ok' : st === 'Suspended' ? 'warn' : 'bad';
      return `<tr>
        <td><code>${esc(l.key_prefix)}</code></td>
        <td>${esc(l.label || '—')}</td>
        <td><span class="badge ${cls}">${esc(st)}</span></td>
        <td>${esc(l.max_seats)}</td>
        <td>${esc(l.session_epoch)}</td>
        <td>${l.expires_at_unix ? esc(fmtTs(l.expires_at_unix)) : 'Perpetual'}</td>
        <td class="row gap-sm">
          ${st === 'Active' ? `<button class="btn sm ghost" data-lic-act="Suspended" data-id="${esc(l.id)}">Suspend</button>` : `<button class="btn sm ghost" data-lic-act="Active" data-id="${esc(l.id)}">Reactivate</button>`}
          ${st !== 'Revoked' ? `<button class="btn sm danger" data-lic-act="Revoked" data-id="${esc(l.id)}">Revoke</button>` : ''}
        </td>
      </tr>`;
    }).join('') || '<tr><td colspan="7" class="muted">No licenses issued yet.</td></tr>';
  } else if (tab === 'devices') {
    const d = await api('/admin/api/devices');
    $('devices-table').querySelector('tbody').innerHTML = d.items.map((dv) => {
      const st = DEV_STATUS[dv.status] ?? String(dv.status);
      const cls = st === 'Active' ? 'ok' : st === 'Unbound' ? 'warn' : 'bad';
      return `<tr>
        <td><code>${esc(dv.device_key_id)}</code></td>
        <td><code>${esc(dv.license_id.slice(0, 14))}…</code></td>
        <td>${esc(dv.fingerprint_label || '—')}</td>
        <td><span class="badge ${cls}">${esc(st)}</span></td>
        <td>${esc(fmtTs(dv.last_seen_at_unix))}</td>
        <td class="row gap-sm">
          ${st === 'Active' ? `<button class="btn sm" data-dev-act="unbind" data-id="${esc(dv.id)}">Unbind</button><button class="btn sm danger" data-dev-act="ban" data-id="${esc(dv.id)}">Ban</button>` : `<button class="btn sm" data-dev-act="restore" data-id="${esc(dv.id)}">Restore</button>`}
        </td>
      </tr>`;
    }).join('') || '<tr><td colspan="6" class="muted">No bound devices yet.</td></tr>';
  } else if (tab === 'keys') {
    const d = await api('/admin/api/keys');
    $('keys-table').querySelector('tbody').innerHTML = d.items.map((k) => `
      <tr>
        <td><code>${esc(k.key_id)}</code></td>
        <td>${esc(k.algorithm)}</td>
        <td>${k.is_primary ? '<span class="badge ok">Primary</span>' : '<span class="badge warn">Verify-only</span>'}</td>
        <td><code>${esc(k.public_key_base64_url)}</code></td>
        <td>${esc(fmtTs(k.created_at_unix))}</td>
      </tr>`).join('');
  } else if (tab === 'webhooks') {
    const d = await api('/admin/api/webhooks');
    $('webhooks-table').querySelector('tbody').innerHTML = d.items.map((w) => `
      <tr>
        <td>${esc(w.name)}</td>
        <td><code>${esc(w.url)}</code></td>
        <td><code>${esc((w.events || []).join(', '))}</code></td>
        <td><code>${esc(w.secret_hint)}</code></td>
        <td><button class="btn sm danger" data-wh-del="${esc(w.id)}">Delete</button></td>
      </tr>`).join('') || '<tr><td colspan="5" class="muted">No outbound webhooks configured.</td></tr>';
  } else if (tab === 'audit') {
    const d = await api('/admin/api/audit?limit=150');
    $('audit-table').querySelector('tbody').innerHTML = d.items.map((a) => `
      <tr>
        <td>${esc(a.sequence)}</td>
        <td>${esc(fmtTs(a.occurred_at_unix))}</td>
        <td>${esc(a.actor_kind)}:<code>${esc(a.actor_id)}</code></td>
        <td><code>${esc(a.action)}</code></td>
        <td>${esc(a.target_type)}:<code>${esc(a.target_id.slice(0, 14))}</code></td>
        <td><code>${esc(a.entry_hash_hex.slice(0, 16))}…</code></td>
      </tr>`).join('') || '<tr><td colspan="6" class="muted">No audit entries yet.</td></tr>';
  }
}

function enterApp(me) {
  currentUser = me;
  csrfToken = me.csrf_token;
  $('session-pill').textContent = `${me.username} (${me.role})`;
  $('login-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');
  switchTab(currentTab);
}

$('login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('login-error').classList.add('hidden');
  try {
    const me = await api('/admin/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username: $('login-user').value, password: $('login-pass').value }),
    });
    enterApp(me);
  } catch (err) {
    $('login-error').textContent = 'Login failed: ' + err.message;
    $('login-error').classList.remove('hidden');
  }
});

$('logout-btn').addEventListener('click', async () => {
  try { await api('/admin/api/auth/logout', { method: 'POST' }); } catch {}
  csrfToken = null; currentUser = null;
  $('app-view').classList.add('hidden');
  $('login-view').classList.remove('hidden');
});

$('theme-toggle').addEventListener('click', () => {
  darkMode = !darkMode;
  document.documentElement.dataset.theme = darkMode ? 'dark' : 'light';
  $('theme-toggle').textContent = darkMode ? 'Light' : 'Dark';
});

$('nav').addEventListener('click', (ev) => {
  const btn = ev.target.closest('button[data-tab]');
  if (btn) switchTab(btn.dataset.tab);
});
$('refresh-btn').addEventListener('click', () => loadTab(currentTab).catch((e) => showToast(e.message)));
$('stepup-btn').addEventListener('click', () => promptStepUp());

$('product-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const builds = $('p-builds').value.split(',').map((x) => x.trim()).filter(Boolean);
  try {
    await api('/admin/api/products', {
      method: 'POST',
      body: JSON.stringify({
        code: $('p-code').value,
        name: $('p-name').value,
        default_max_seats: Number($('p-seats').value || 1),
        default_lease_ttl_seconds: Number($('p-ttl').value || 3600),
        default_grace_seconds: Number($('p-grace').value || 300),
        accepted_builds: builds,
        require_build_allowlist: $('p-req-build').checked,
      }),
    });
    ev.target.reset();
    showToast('Product created.');
    await loadTab('products');
  } catch (err) { showToast(err.message); }
});

$('license-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const res = await api('/admin/api/licenses', {
      method: 'POST',
      body: JSON.stringify({
        product_id: $('l-product').value,
        count: Number($('l-count').value || 1),
        label: $('l-label').value,
        max_seats: $('l-seats').value ? Number($('l-seats').value) : null,
        duration_days: $('l-days').value ? Number($('l-days').value) : null,
      }),
    });
    const box = $('issued-keys-box');
    box.textContent = 'Shown ONCE — copy now:\n' + res.items.map((x) => `${x.license_key}  (${x.id})`).join('\n');
    box.classList.remove('hidden');
    showToast(`Issued ${res.count} license key(s).`);
    await loadTab('licenses');
  } catch (err) { showToast(err.message); }
});

$('licenses-table').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-lic-act]');
  if (!btn) return;
  try {
    await api(`/admin/api/licenses/${btn.dataset.id}/status`, { method: 'POST', body: JSON.stringify({ status: btn.dataset.licAct }) });
    showToast(`License set to ${btn.dataset.licAct}.`);
    await loadTab('licenses');
  } catch (err) { showToast(err.message); }
});

$('devices-table').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-dev-act]');
  if (!btn) return;
  try {
    await api(`/admin/api/devices/${btn.dataset.id}/${btn.dataset.devAct}`, { method: 'POST' });
    showToast(`Device action '${btn.dataset.devAct}' applied (sibling devices unaffected).`);
    await loadTab('devices');
  } catch (err) { showToast(err.message); }
});

$('sweep-btn').addEventListener('click', async () => {
  try {
    const r = await api('/admin/api/sessions/sweep', { method: 'POST' });
    showToast(`Swept ${r.expired_sessions} expired session(s), ${r.purged_challenges} challenge(s).`);
    await loadTab('devices');
  } catch (err) { showToast(err.message); }
});

$('rotate-key-btn').addEventListener('click', async () => {
  try {
    const r = await api('/admin/api/keys/rotate', { method: 'POST' });
    showToast(`Rotated primary signing key -> ${r.key_id}`);
    await loadTab('keys');
  } catch (err) { showToast(err.message); }
});

$('webhook-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const events = $('w-events').value.split(',').map((x) => x.trim()).filter(Boolean);
    const r = await api('/admin/api/webhooks', { method: 'POST', body: JSON.stringify({ name: $('w-name').value, url: $('w-url').value, events }) });
    const box = $('webhook-secret-box');
    box.textContent = `Signing secret (shown ONCE): ${r.signing_secret}`;
    box.classList.remove('hidden');
    ev.target.reset();
    $('w-events').value = '*';
    showToast('Webhook registered.');
    await loadTab('webhooks');
  } catch (err) { showToast(err.message); }
});

$('webhooks-table').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-wh-del]');
  if (!btn) return;
  try {
    await api(`/admin/api/webhooks/${btn.dataset.whDel}`, { method: 'DELETE' });
    showToast('Webhook deleted.');
    await loadTab('webhooks');
  } catch (err) { showToast(err.message); }
});

$('verify-audit-btn').addEventListener('click', async () => {
  try {
    const r = await api('/admin/api/audit/verify');
    const b = $('audit-verify-banner');
    b.className = `alert ${r.valid ? 'ok' : 'error'}`;
    b.textContent = r.valid
      ? `Chain verified OK across ${r.checked_entries} sequential entries.`
      : `Chain TAMPER DETECTED at sequence ${r.first_invalid_sequence}: ${r.reason}`;
    b.classList.remove('hidden');
  } catch (err) { showToast(err.message); }
});

// Check existing HttpOnly session on boot
api('/admin/api/auth/me').then(enterApp).catch(() => {});
