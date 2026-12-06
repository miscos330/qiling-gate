// QilingGate Admin Console v0.2.1
// Security invariant: CSRF token and session state stay strictly inside module memory (zero localStorage).
let csrfToken = null;
let currentTab = 'overview';
let currentUser = null;
let darkMode = false;
let lang = (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
let cachedProducts = [];
let cachedLicenses = [];

const $ = (id) => document.getElementById(id);
const LIC_STATUS = ['Active', 'Suspended', 'Revoked', 'Expired'];
const DEV_STATUS = ['Active', 'Unbound', 'Banned'];
const ROLE_LEVEL = { auditor: 1, operator: 2, owner: 3 };

const I18N = {
  en: {
    loginSub: 'Self-hosted Ed25519 Licensing Console',
    username: 'Username',
    password: 'Password',
    passwordMin8: 'Password (min 8 chars)',
    signIn: 'Sign in',
    signOut: 'Sign out',
    loginFoot: 'HttpOnly session cookie + in-memory CSRF token (zero localStorage token persistence).',
    navOverview: 'Overview',
    navProducts: 'Products',
    navLicenses: 'Licenses',
    navDevices: 'Devices & Seats',
    navKeys: 'Signing Keys',
    navWebhooks: 'Webhooks',
    navUsers: 'Admin Users',
    navAudit: 'Audit Chain',
    themeDark: 'Dark',
    themeLight: 'Light',
    apiDocs: 'API Docs',
    stepUpAuth: 'Step-Up Auth',
    refresh: 'Refresh',
    runtimeConfig: 'Runtime Configuration',
    createProduct: 'Create Product',
    editProductTitle: 'Edit Product',
    addProduct: 'Add Product',
    saveChanges: 'Save Changes',
    defaultSeats: 'Default Seats',
    leaseTtl: 'Lease TTL (s)',
    graceSec: 'Grace (s)',
    acceptedBuilds: 'Accepted Builds (comma)',
    enforceAllowlist: 'Enforce build allowlist',
    colCode: 'Code',
    colName: 'Name',
    colSeats: 'Seats',
    colTtlGrace: 'TTL / Grace',
    colAllowlist: 'Build Allowlist',
    colActions: 'Actions',
    colKey: 'Key',
    colLabel: 'Label',
    colStatus: 'Status',
    colEpoch: 'Epoch',
    colExpires: 'Expires',
    colDeviceKey: 'Device Key ID',
    colLicense: 'License',
    colLastSeen: 'Last Seen',
    colKeyId: 'Key ID',
    colAlgorithm: 'Algorithm',
    colState: 'State',
    colPubKey: 'Public Key (base64url)',
    colCreated: 'Created',
    colUrl: 'URL',
    colEvents: 'Events',
    colSecret: 'Secret',
    colTime: 'Time',
    colEvent: 'Event',
    colWebhookId: 'Webhook',
    colError: 'Error',
    colRole: 'Role',
    colActor: 'Actor',
    colAction: 'Action',
    colTarget: 'Target',
    colHash: 'Hash',
    generateLicenses: 'Generate Licenses',
    product: 'Product',
    batchCount: 'Batch Count',
    maxSeats: 'Max Seats',
    durationDays: 'Duration (days, blank=perpetual)',
    issueKeys: 'Issue Keys',
    filterAll: 'All statuses',
    stActive: 'Active',
    stSuspended: 'Suspended',
    stRevoked: 'Revoked',
    stExpired: 'Expired',
    exportCsv: 'Export CSV',
    searchPlaceholder: 'Search key / label / id…',
    verifyOfflineTitle: 'Verify Offline Lease (.qlic / Envelope JSON)',
    verifyOfflineSub: 'Paste a signed Ed25519 envelope JSON to run stateless signature and expiry verification via POST /v2/leases/verify-offline.',
    verifySignature: 'Verify Signature',
    clear: 'Clear',
    boundDevices: 'Bound Devices',
    boundDevicesSub: 'Unbinding a single device releases only its session without bumping license-wide session_epoch.',
    sweepSeats: 'Sweep Expired Seats',
    signingKeysTitle: 'Ed25519 Signing Keys',
    signingKeysSub: 'Retired keys remain verify-enabled during lease overlap; rotation requires Owner role and Step-Up auth.',
    rotateKey: 'Rotate Primary Key',
    addWebhook: 'Add Outbound Webhook',
    endpointUrl: 'Endpoint URL',
    eventsComma: 'Events (comma or *)',
    createWebhook: 'Create Webhook',
    configuredEndpoints: 'Configured Endpoints',
    deliveryLogs: 'Recent Delivery Logs',
    createAdminUser: 'Create Admin User (RBAC)',
    addUser: 'Create User',
    auditTitle: 'Tamper-Evident Audit Chain',
    auditSub: 'Normalized-before-hash length-prefixed SHA-256 chain.',
    verifyIntegrity: 'Verify Integrity',
    stepUpTitle: 'Step-Up Verification',
    stepUpSub: 'Re-enter your admin password to authorize sensitive changes for the next 10 minutes.',
    cancel: 'Cancel',
    confirm: 'Confirm',
    edit: 'Edit',
    suspend: 'Suspend',
    reactivate: 'Reactivate',
    revoke: 'Revoke',
    unbind: 'Unbind',
    ban: 'Ban',
    restore: 'Restore',
    del: 'Delete',
    you: 'Current',
    anyBuild: 'Any build',
    perpetual: 'Perpetual',
    primary: 'Primary',
    verifyOnly: 'Verify-only',
    emptyProducts: 'No products yet.',
    emptyLicenses: 'No matching licenses.',
    emptyDevices: 'No bound devices yet.',
    emptyWebhooks: 'No outbound webhooks configured.',
    emptyDeliveries: 'No webhook deliveries recorded yet.',
    emptyUsers: 'No admin users found.',
    emptyAudit: 'No audit entries yet.',
    kpiProducts: 'Products',
    kpiActiveLic: 'Active Licenses',
    kpiRevokedLic: 'Revoked / Suspended',
    kpiActiveDev: 'Active Devices',
    kpiLiveSess: 'Live Sessions',
    kpiWebhooks: 'Webhooks',
    kpiAudit: 'Audit Entries',
    kvTenant: 'Tenant',
    kvStorage: 'Storage Adapter',
    kvSigner: 'Signer Adapter',
    kvPrimaryKey: 'Primary Key ID',
    kvClock: 'Server Clock',
    tabs: {
      overview: ['Overview', 'Live tenant telemetry and cryptographic signing status.'],
      products: ['Products', 'Single database source of truth for seats, lease TTL, and accepted builds.'],
      licenses: ['Licenses', 'HMAC-SHA256 hashed license keys with floating seats and session epochs.'],
      devices: ['Devices & Seats', 'Ed25519 device keys bound to licenses. Unbinding preserves sibling devices.'],
      keys: ['Signing Keys', 'Built-in Ed25519 keyring with zero-downtime rotation and TTL verification cache.'],
      webhooks: ['Webhooks', 'Provider-agnostic HMAC-SHA256 outbound notifications and delivery logs.'],
      users: ['Admin Users', 'Role-based access control: owner > operator > auditor.'],
      audit: ['Audit Chain', 'Tamper-evident length-prefixed SHA-256 chain.'],
    },
  },
  zh: {
    loginSub: '自托管 Ed25519 开源授权控制台',
    username: '用户名',
    password: '密码',
    passwordMin8: '密码（至少 8 位）',
    signIn: '登录',
    signOut: '退出',
    loginFoot: 'HttpOnly 会话 Cookie + 纯内存 CSRF Token（绝不写入 localStorage）。',
    navOverview: '概览',
    navProducts: '产品管理',
    navLicenses: '许可与卡密',
    navDevices: '设备与席位',
    navKeys: '签名密钥',
    navWebhooks: 'Webhook',
    navUsers: '管理员权限',
    navAudit: '审计哈希链',
    themeDark: '暗色',
    themeLight: '亮色',
    apiDocs: 'API 文档',
    stepUpAuth: '二次验证',
    refresh: '刷新',
    runtimeConfig: '运行配置',
    createProduct: '新建产品',
    editProductTitle: '编辑产品',
    addProduct: '添加产品',
    saveChanges: '保存修改',
    defaultSeats: '默认席位数',
    leaseTtl: '租约 TTL (秒)',
    graceSec: '宽限期 (秒)',
    acceptedBuilds: '允许版本（逗号分隔）',
    enforceAllowlist: '启用版本白名单',
    colCode: '代号',
    colName: '名称',
    colSeats: '席位',
    colTtlGrace: 'TTL / 宽限',
    colAllowlist: '版本白名单',
    colActions: '操作',
    colKey: '密钥前缀',
    colLabel: '备注标签',
    colStatus: '状态',
    colEpoch: '纪元',
    colExpires: '到期时间',
    colDeviceKey: '设备公钥 ID',
    colLicense: '所属许可',
    colLastSeen: '最近心跳',
    colKeyId: '密钥 ID',
    colAlgorithm: '算法',
    colState: '状态',
    colPubKey: '公钥 (base64url)',
    colCreated: '创建时间',
    colUrl: '地址',
    colEvents: '订阅事件',
    colSecret: '密钥提示',
    colTime: '时间',
    colEvent: '事件类型',
    colWebhookId: 'Webhook',
    colError: '错误信息',
    colRole: '角色',
    colActor: '操作者',
    colAction: '动作',
    colTarget: '目标',
    colHash: '条目哈希',
    generateLicenses: '批量签发许可',
    product: '所属产品',
    batchCount: '签发数量',
    maxSeats: '最大席位',
    durationDays: '有效天数（留空=永久）',
    issueKeys: '立即签发',
    filterAll: '全部状态',
    stActive: '有效',
    stSuspended: '已暂停',
    stRevoked: '已吊销',
    stExpired: '已过期',
    exportCsv: '导出 CSV',
    searchPlaceholder: '搜索前缀 / 标签 / ID…',
    verifyOfflineTitle: '离线租约验签（.qlic / Envelope JSON）',
    verifyOfflineSub: '粘贴已签名的 Ed25519 信封 JSON，调用 POST /v2/leases/verify-offline 执行无状态验签与有效期校验。',
    verifySignature: '立即验签',
    clear: '清空',
    boundDevices: '已绑定设备',
    boundDevicesSub: '解绑单个设备仅撤销该设备会话，不会自增整张卡密的 session_epoch。',
    sweepSeats: '回收过期席位',
    signingKeysTitle: 'Ed25519 签名密钥库',
    signingKeysSub: '退役密钥在租约重叠期内保持可验签；轮换主密钥需 owner 角色及二次验证。',
    rotateKey: '轮换主密钥',
    addWebhook: '新增出站 Webhook',
    endpointUrl: '接收地址 URL',
    eventsComma: '事件（逗号分隔或 *）',
    createWebhook: '创建 Webhook',
    configuredEndpoints: '已配置端点',
    deliveryLogs: '近期投递日志',
    createAdminUser: '新建管理员账号（RBAC）',
    addUser: '创建账号',
    auditTitle: '防篡改 SHA-256 审计链',
    auditSub: '字段先归一化再进行长度前缀 SHA-256 链式哈希。',
    verifyIntegrity: '校验全链完整性',
    stepUpTitle: '敏感操作二次验证',
    stepUpSub: '请重新输入管理员密码，授权未来 10 分钟内的敏感操作。',
    cancel: '取消',
    confirm: '确认',
    edit: '编辑',
    suspend: '暂停',
    reactivate: '恢复',
    revoke: '吊销',
    unbind: '解绑',
    ban: '封禁',
    restore: '解封',
    del: '删除',
    you: '当前账号',
    anyBuild: '不限版本',
    perpetual: '永久有效',
    primary: '主密钥',
    verifyOnly: '仅验签',
    emptyProducts: '暂无产品。',
    emptyLicenses: '没有匹配的许可记录。',
    emptyDevices: '暂无已绑定设备。',
    emptyWebhooks: '暂未配置出站 Webhook。',
    emptyDeliveries: '暂无 Webhook 投递记录。',
    emptyUsers: '暂无管理员账号。',
    emptyAudit: '暂无审计日志。',
    kpiProducts: '产品数',
    kpiActiveLic: '有效许可',
    kpiRevokedLic: '吊销 / 暂停',
    kpiActiveDev: '活跃设备',
    kpiLiveSess: '在线会话',
    kpiWebhooks: 'Webhook',
    kpiAudit: '审计条目',
    kvTenant: '租户',
    kvStorage: '存储适配器',
    kvSigner: '签名器适配器',
    kvPrimaryKey: '当前主密钥 ID',
    kvClock: '服务端时钟',
    tabs: {
      overview: ['概览', '租户实时指标与加密签名运行状态。'],
      products: ['产品管理', '席位、租约 TTL 与客户端版本白名单的单一数据库事实源。'],
      licenses: ['许可与卡密', 'HMAC-SHA256 哈希存储，支持浮动席位与会话纪元控制。'],
      devices: ['设备与席位', '与许可绑定的 Ed25519 设备公钥，单设备解绑不影响同卡其他设备。'],
      keys: ['签名密钥', '内置 Ed25519 密钥库，支持零停机轮换与 TTL 验签缓存。'],
      webhooks: ['Webhook', '平台无关的 HMAC-SHA256 出站事件通知与投递日志。'],
      users: ['管理员权限', '多管理员 RBAC 权限分级：owner > operator > auditor。'],
      audit: ['审计哈希链', '防篡改长度前缀 SHA-256 链式审计日志。'],
    },
  },
};

function t(key) {
  return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
}

function hasRole(minRole) {
  if (!currentUser) return false;
  return (ROLE_LEVEL[(currentUser.role || '').toLowerCase()] || 0) >= (ROLE_LEVEL[minRole] || 99);
}

function applyI18n() {
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const k = el.getAttribute('data-i18n');
    if (k && typeof t(k) === 'string') el.textContent = t(k);
  });
  const searchEl = $('lic-search');
  if (searchEl) searchEl.placeholder = t('searchPlaceholder');
  const nextLabel = lang === 'en' ? '中文' : 'EN';
  $('lang-toggle').textContent = nextLabel;
  $('login-lang-toggle').textContent = nextLabel;
  $('theme-toggle').textContent = darkMode ? t('themeLight') : t('themeDark');
  const meta = (I18N[lang].tabs && I18N[lang].tabs[currentTab]) || [currentTab, ''];
  $('page-title').textContent = meta[0];
  $('page-sub').textContent = meta[1];
}

function applyRbacVisibility() {
  document.querySelectorAll('[data-min-role]').forEach((el) => {
    const req = el.getAttribute('data-min-role');
    el.classList.toggle('hidden', !hasRole(req));
  });
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function csvCell(v) {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

function fmtTs(u) {
  if (!u) return '—';
  return new Date(u * 1000).toLocaleString();
}

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  setTimeout(() => el.classList.add('hidden'), 3200);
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
    throw new Error(lang === 'zh' ? '已取消二次验证。' : 'Step-up authentication cancelled.');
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
        showToast(lang === 'zh' ? '二次验证通过（10 分钟有效）。' : 'Step-up verified (10 min window).');
        cleanup(); dlg.close(); resolve(true);
      } catch (err) {
        showToast((lang === 'zh' ? '二次验证失败: ' : 'Step-up failed: ') + err.message);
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

function getFilteredLicenses() {
  const q = ($('lic-search')?.value || '').trim().toLowerCase();
  const stFilter = $('lic-status-filter')?.value || '';
  return cachedLicenses.filter((l) => {
    const st = LIC_STATUS[l.status] ?? String(l.status);
    if (stFilter && st !== stFilter) return false;
    if (!q) return true;
    return (l.key_prefix || '').toLowerCase().includes(q)
      || (l.label || '').toLowerCase().includes(q)
      || (l.id || '').toLowerCase().includes(q);
  });
}

function renderLicensesTable() {
  const canEdit = hasRole('operator');
  const rows = getFilteredLicenses();
  $('licenses-table').querySelector('tbody').innerHTML = rows.map((l) => {
    const st = LIC_STATUS[l.status] ?? String(l.status);
    const stLabel = t(`st${st}`) || st;
    const cls = st === 'Active' ? 'ok' : st === 'Suspended' ? 'warn' : 'bad';
    const actions = canEdit
      ? `${st === 'Active'
          ? `<button class="btn sm ghost" data-lic-act="Suspended" data-id="${esc(l.id)}">${esc(t('suspend'))}</button>`
          : `<button class="btn sm ghost" data-lic-act="Active" data-id="${esc(l.id)}">${esc(t('reactivate'))}</button>`}
         ${st !== 'Revoked' ? `<button class="btn sm danger" data-lic-act="Revoked" data-id="${esc(l.id)}">${esc(t('revoke'))}</button>` : ''}`
      : '<span class="muted">—</span>';
    return `<tr>
      <td><code>${esc(l.key_prefix)}</code></td>
      <td>${esc(l.label || '—')}</td>
      <td><span class="badge ${cls}">${esc(stLabel)}</span></td>
      <td>${esc(l.max_seats)}</td>
      <td>${esc(l.session_epoch)}</td>
      <td>${l.expires_at_unix ? esc(fmtTs(l.expires_at_unix)) : esc(t('perpetual'))}</td>
      <td class="row gap-sm">${actions}</td>
    </tr>`;
  }).join('') || `<tr><td colspan="7" class="muted">${esc(t('emptyLicenses'))}</td></tr>`;
}

function switchTab(tab) {
  if (tab === 'users' && !hasRole('owner')) tab = 'overview';
  currentTab = tab;
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('hidden', p.id !== `tab-${tab}`));
  const meta = (I18N[lang].tabs && I18N[lang].tabs[tab]) || [tab, ''];
  $('page-title').textContent = meta[0];
  $('page-sub').textContent = meta[1];
  loadTab(tab).catch((e) => showToast(e.message));
}

async function loadTab(tab) {
  if (tab === 'overview') {
    const d = await api('/admin/api/dashboard');
    const s = d.stats;
    $('kpi-grid').innerHTML = [
      [t('kpiProducts'), s.products],
      [t('kpiActiveLic'), s.active_licenses],
      [t('kpiRevokedLic'), s.revoked_or_suspended_licenses],
      [t('kpiActiveDev'), s.active_devices],
      [t('kpiLiveSess'), s.active_sessions],
      [t('kpiWebhooks'), s.enabled_webhooks],
      [t('kpiAudit'), s.audit_entries],
    ].map(([l, v]) => `<div class="kpi"><div class="label">${esc(l)}</div><div class="val">${esc(v)}</div></div>`).join('');
    $('runtime-kv').innerHTML = [
      [t('kvTenant'), `${d.tenant?.name ?? '—'} (${d.tenant?.slug ?? '—'})`],
      [t('kvStorage'), d.storage],
      [t('kvSigner'), d.signer],
      [t('kvPrimaryKey'), d.active_key_id],
      [t('kvClock'), fmtTs(d.server_unix)],
    ].map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join('');
  } else if (tab === 'products') {
    const d = await api('/admin/api/products');
    cachedProducts = d.items || [];
    const canEdit = hasRole('operator');
    $('products-table').querySelector('tbody').innerHTML = cachedProducts.map((p) => `
      <tr>
        <td><code>${esc(p.code)}</code></td>
        <td>${esc(p.name)}</td>
        <td>${esc(p.default_max_seats)}</td>
        <td>${esc(p.default_lease_ttl_seconds)}s / +${esc(p.default_grace_seconds)}s</td>
        <td>${p.require_build_allowlist ? `<code>${esc((p.accepted_builds || []).join(', ') || '(empty)')}</code>` : `<span class="muted">${esc(t('anyBuild'))}</span>`}</td>
        <td>${canEdit ? `<button class="btn sm ghost" data-prod-edit="${esc(p.id)}">${esc(t('edit'))}</button>` : '<span class="muted">—</span>'}</td>
      </tr>`).join('') || `<tr><td colspan="6" class="muted">${esc(t('emptyProducts'))}</td></tr>`;
  } else if (tab === 'licenses') {
    const [prods, lics] = await Promise.all([api('/admin/api/products'), api('/admin/api/licenses')]);
    cachedProducts = prods.items || [];
    cachedLicenses = lics.items || [];
    $('l-product').innerHTML = cachedProducts.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.code)})</option>`).join('');
    renderLicensesTable();
  } else if (tab === 'devices') {
    const d = await api('/admin/api/devices');
    const canEdit = hasRole('operator');
    $('devices-table').querySelector('tbody').innerHTML = (d.items || []).map((dv) => {
      const st = DEV_STATUS[dv.status] ?? String(dv.status);
      const cls = st === 'Active' ? 'ok' : st === 'Unbound' ? 'warn' : 'bad';
      const actions = canEdit
        ? (st === 'Active'
            ? `<button class="btn sm" data-dev-act="unbind" data-id="${esc(dv.id)}">${esc(t('unbind'))}</button><button class="btn sm danger" data-dev-act="ban" data-id="${esc(dv.id)}">${esc(t('ban'))}</button>`
            : `<button class="btn sm" data-dev-act="restore" data-id="${esc(dv.id)}">${esc(t('restore'))}</button>`)
        : '<span class="muted">—</span>';
      return `<tr>
        <td><code>${esc(dv.device_key_id)}</code></td>
        <td><code>${esc(dv.license_id.slice(0, 14))}…</code></td>
        <td>${esc(dv.fingerprint_label || '—')}</td>
        <td><span class="badge ${cls}">${esc(st)}</span></td>
        <td>${esc(fmtTs(dv.last_seen_at_unix))}</td>
        <td class="row gap-sm">${actions}</td>
      </tr>`;
    }).join('') || `<tr><td colspan="6" class="muted">${esc(t('emptyDevices'))}</td></tr>`;
  } else if (tab === 'keys') {
    const d = await api('/admin/api/keys');
    $('keys-table').querySelector('tbody').innerHTML = (d.items || []).map((k) => `
      <tr>
        <td><code>${esc(k.key_id)}</code></td>
        <td>${esc(k.algorithm)}</td>
        <td>${k.is_primary ? `<span class="badge ok">${esc(t('primary'))}</span>` : `<span class="badge warn">${esc(t('verifyOnly'))}</span>`}</td>
        <td><code>${esc(k.public_key_base64_url)}</code></td>
        <td>${esc(fmtTs(k.created_at_unix))}</td>
      </tr>`).join('');
  } else if (tab === 'webhooks') {
    const [wh, del] = await Promise.all([api('/admin/api/webhooks'), api('/admin/api/webhooks/deliveries')]);
    const isOwner = hasRole('owner');
    $('webhooks-table').querySelector('tbody').innerHTML = (wh.items || []).map((w) => `
      <tr>
        <td>${esc(w.name)}</td>
        <td><code>${esc(w.url)}</code></td>
        <td><code>${esc((w.events || []).join(', '))}</code></td>
        <td><code>${esc(w.secret_hint)}</code></td>
        <td>${isOwner ? `<button class="btn sm danger" data-wh-del="${esc(w.id)}">${esc(t('del'))}</button>` : '<span class="muted">—</span>'}</td>
      </tr>`).join('') || `<tr><td colspan="5" class="muted">${esc(t('emptyWebhooks'))}</td></tr>`;
    $('deliveries-table').querySelector('tbody').innerHTML = (del.items || []).map((r) => `
      <tr>
        <td>${esc(fmtTs(r.attempted_at_unix))}</td>
        <td><code>${esc(r.event_type)}</code></td>
        <td><code>${esc((r.webhook_id || '').slice(0, 14))}…</code></td>
        <td><span class="badge ${r.succeeded ? 'ok' : 'bad'}">${r.http_status ? `HTTP ${esc(r.http_status)}` : (r.succeeded ? 'OK' : 'ERR')}</span></td>
        <td class="wrap-cell muted">${esc(r.error_message || '—')}</td>
      </tr>`).join('') || `<tr><td colspan="5" class="muted">${esc(t('emptyDeliveries'))}</td></tr>`;
  } else if (tab === 'users' && hasRole('owner')) {
    const d = await api('/admin/api/users');
    $('users-table').querySelector('tbody').innerHTML = (d.items || []).map((u) => {
      const cls = u.role === 'owner' ? 'info' : u.role === 'operator' ? 'ok' : 'warn';
      return `<tr>
        <td><strong>${esc(u.username)}</strong>${u.is_self ? ` <span class="badge info">${esc(t('you'))}</span>` : ''}</td>
        <td><span class="badge ${cls}">${esc(u.role)}</span></td>
        <td>${esc(fmtTs(u.created_at_unix))}</td>
        <td><button class="btn sm danger" data-user-del="${esc(u.id)}" ${u.is_self ? 'disabled' : ''}>${esc(t('del'))}</button></td>
      </tr>`;
    }).join('') || `<tr><td colspan="4" class="muted">${esc(t('emptyUsers'))}</td></tr>`;
  } else if (tab === 'audit') {
    const d = await api('/admin/api/audit?limit=150');
    $('audit-table').querySelector('tbody').innerHTML = (d.items || []).map((a) => `
      <tr>
        <td>${esc(a.sequence)}</td>
        <td>${esc(fmtTs(a.occurred_at_unix))}</td>
        <td>${esc(a.actor_kind)}:<code>${esc(a.actor_id)}</code></td>
        <td><code>${esc(a.action)}</code></td>
        <td>${esc(a.target_type)}:<code>${esc(a.target_id.slice(0, 14))}</code></td>
        <td><code>${esc(a.entry_hash_hex.slice(0, 16))}…</code></td>
      </tr>`).join('') || `<tr><td colspan="6" class="muted">${esc(t('emptyAudit'))}</td></tr>`;
  }
}

function enterApp(me) {
  currentUser = me;
  csrfToken = me.csrf_token;
  $('session-pill').textContent = `${me.username} (${me.role})`;
  $('login-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');
  applyRbacVisibility();
  applyI18n();
  switchTab(currentTab);
}

function toggleLang() {
  lang = lang === 'en' ? 'zh' : 'en';
  applyI18n();
  if (currentUser) loadTab(currentTab).catch((e) => showToast(e.message));
}

$('lang-toggle').addEventListener('click', toggleLang);
$('login-lang-toggle').addEventListener('click', toggleLang);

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
    $('login-error').textContent = (lang === 'zh' ? '登录失败: ' : 'Login failed: ') + err.message;
    $('login-error').classList.remove('hidden');
  }
});

$('logout-btn').addEventListener('click', async () => {
  try { await api('/admin/api/auth/logout', { method: 'POST' }); } catch {}
  csrfToken = null;
  currentUser = null;
  cachedProducts = [];
  cachedLicenses = [];
  $('app-view').classList.add('hidden');
  $('login-view').classList.remove('hidden');
});

$('theme-toggle').addEventListener('click', () => {
  darkMode = !darkMode;
  document.documentElement.dataset.theme = darkMode ? 'dark' : 'light';
  $('theme-toggle').textContent = darkMode ? t('themeLight') : t('themeDark');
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
    showToast(lang === 'zh' ? '产品已创建。' : 'Product created.');
    await loadTab('products');
  } catch (err) { showToast(err.message); }
});

$('products-table').addEventListener('click', (ev) => {
  const btn = ev.target.closest('button[data-prod-edit]');
  if (!btn) return;
  const prod = cachedProducts.find((p) => p.id === btn.dataset.prodEdit);
  if (!prod) return;
  $('pe-id').value = prod.id;
  $('pe-code').value = prod.code;
  $('pe-name').value = prod.name;
  $('pe-seats').value = prod.default_max_seats;
  $('pe-ttl').value = prod.default_lease_ttl_seconds;
  $('pe-grace').value = prod.default_grace_seconds;
  $('pe-builds').value = (prod.accepted_builds || []).join(', ');
  $('pe-req-build').checked = !!prod.require_build_allowlist;
  $('product-edit-dialog').showModal();
});

$('pe-cancel').addEventListener('click', () => $('product-edit-dialog').close());

$('product-edit-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('pe-id').value;
  const builds = $('pe-builds').value.split(',').map((x) => x.trim()).filter(Boolean);
  try {
    await api(`/admin/api/products/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify({
        name: $('pe-name').value.trim(),
        default_max_seats: Number($('pe-seats').value || 1),
        default_lease_ttl_seconds: Number($('pe-ttl').value || 3600),
        default_grace_seconds: Number($('pe-grace').value || 0),
        accepted_builds: builds,
        require_build_allowlist: $('pe-req-build').checked,
      }),
    });
    $('product-edit-dialog').close();
    showToast(lang === 'zh' ? '产品配置已更新。' : 'Product updated.');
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
    const hdr = lang === 'zh' ? '仅显示一次，请立即保存：' : 'Shown ONCE — copy now:';
    box.textContent = `${hdr}\n` + res.items.map((x) => `${x.license_key}  (${x.id})`).join('\n');
    box.classList.remove('hidden');
    showToast(lang === 'zh' ? `已签发 ${res.count} 张许可。` : `Issued ${res.count} license key(s).`);
    await loadTab('licenses');
  } catch (err) { showToast(err.message); }
});

$('lic-search').addEventListener('input', renderLicensesTable);
$('lic-status-filter').addEventListener('change', renderLicensesTable);
$('lic-export-csv').addEventListener('click', () => {
  const rows = getFilteredLicenses();
  const header = ['id', 'product_id', 'key_prefix', 'label', 'status', 'max_seats', 'session_epoch', 'expires_at_unix'];
  const lines = [header.join(',')];
  for (const l of rows) {
    lines.push([
      l.id,
      l.product_id,
      l.key_prefix,
      l.label || '',
      LIC_STATUS[l.status] ?? String(l.status),
      l.max_seats,
      l.session_epoch,
      l.expires_at_unix || '',
    ].map(csvCell).join(','));
  }
  const blob = new Blob(['\uFEFF' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `qiling-licenses-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  showToast(lang === 'zh' ? `已导出 ${rows.length} 条记录。` : `Exported ${rows.length} license(s).`);
});

$('verify-offline-clear').addEventListener('click', () => {
  $('verify-offline-input').value = '';
  $('verify-offline-result').classList.add('hidden');
  $('verify-offline-payload').classList.add('hidden');
});

$('verify-offline-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const banner = $('verify-offline-result');
  const box = $('verify-offline-payload');
  banner.classList.add('hidden');
  box.classList.add('hidden');
  let parsed;
  try {
    parsed = JSON.parse($('verify-offline-input').value.trim());
  } catch {
    banner.className = 'alert error';
    banner.textContent = lang === 'zh' ? 'JSON 格式无效。' : 'Invalid JSON syntax.';
    banner.classList.remove('hidden');
    return;
  }
  const envelope = parsed.envelope || parsed.lease_envelope || parsed.offline_license || parsed;
  try {
    const res = await fetch('/v2/leases/verify-offline', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ envelope }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.valid) {
      banner.className = 'alert ok';
      banner.textContent = lang === 'zh' ? '验签通过：Ed25519 签名与有效期均有效。' : 'Valid Ed25519 signature and active lease window.';
      box.textContent = JSON.stringify(data.payload, null, 2);
      box.classList.remove('hidden');
    } else {
      banner.className = 'alert error';
      banner.textContent = (lang === 'zh' ? '验签失败: ' : 'Verification failed: ') + (data.error || `HTTP ${res.status}`);
    }
    banner.classList.remove('hidden');
  } catch (err) {
    banner.className = 'alert error';
    banner.textContent = err.message;
    banner.classList.remove('hidden');
  }
});

$('licenses-table').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-lic-act]');
  if (!btn) return;
  try {
    await api(`/admin/api/licenses/${encodeURIComponent(btn.dataset.id)}/status`, {
      method: 'POST',
      body: JSON.stringify({ status: btn.dataset.licAct }),
    });
    showToast(lang === 'zh' ? `许可状态已更新为 ${btn.dataset.licAct}。` : `License set to ${btn.dataset.licAct}.`);
    await loadTab('licenses');
  } catch (err) { showToast(err.message); }
});

$('devices-table').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-dev-act]');
  if (!btn) return;
  try {
    await api(`/admin/api/devices/${encodeURIComponent(btn.dataset.id)}/${encodeURIComponent(btn.dataset.devAct)}`, { method: 'POST' });
    showToast(lang === 'zh' ? `设备操作 '${btn.dataset.devAct}' 已生效（同卡其他设备不受影响）。` : `Device action '${btn.dataset.devAct}' applied (sibling devices unaffected).`);
    await loadTab('devices');
  } catch (err) { showToast(err.message); }
});

$('sweep-btn').addEventListener('click', async () => {
  try {
    const r = await api('/admin/api/sessions/sweep', { method: 'POST' });
    showToast(lang === 'zh'
      ? `已回收 ${r.expired_sessions} 个过期会话，清理 ${r.purged_challenges} 个挑战。`
      : `Swept ${r.expired_sessions} expired session(s), ${r.purged_challenges} challenge(s).`);
    await loadTab('devices');
  } catch (err) { showToast(err.message); }
});

$('rotate-key-btn').addEventListener('click', async () => {
  try {
    const r = await api('/admin/api/keys/rotate', { method: 'POST' });
    showToast(lang === 'zh' ? `主签名密钥已轮换 -> ${r.key_id}` : `Rotated primary signing key -> ${r.key_id}`);
    await loadTab('keys');
  } catch (err) { showToast(err.message); }
});

$('webhook-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const events = $('w-events').value.split(',').map((x) => x.trim()).filter(Boolean);
    const r = await api('/admin/api/webhooks', {
      method: 'POST',
      body: JSON.stringify({ name: $('w-name').value, url: $('w-url').value, events }),
    });
    const box = $('webhook-secret-box');
    box.textContent = (lang === 'zh' ? '签名密钥（仅显示一次）：' : 'Signing secret (shown ONCE): ') + r.signing_secret;
    box.classList.remove('hidden');
    ev.target.reset();
    $('w-events').value = '*';
    showToast(lang === 'zh' ? 'Webhook 已注册。' : 'Webhook registered.');
    await loadTab('webhooks');
  } catch (err) { showToast(err.message); }
});

$('webhooks-table').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-wh-del]');
  if (!btn) return;
  try {
    await api(`/admin/api/webhooks/${encodeURIComponent(btn.dataset.whDel)}`, { method: 'DELETE' });
    showToast(lang === 'zh' ? 'Webhook 已删除。' : 'Webhook deleted.');
    await loadTab('webhooks');
  } catch (err) { showToast(err.message); }
});

$('user-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const r = await api('/admin/api/users', {
      method: 'POST',
      body: JSON.stringify({
        username: $('u-name').value.trim(),
        password: $('u-pass').value,
        role: $('u-role').value,
      }),
    });
    ev.target.reset();
    showToast(lang === 'zh' ? `已创建管理员 ${r.username} (${r.role})。` : `Created admin ${r.username} (${r.role}).`);
    await loadTab('users');
  } catch (err) { showToast(err.message); }
});

$('users-table').addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-user-del]');
  if (!btn || btn.disabled) return;
  try {
    await api(`/admin/api/users/${encodeURIComponent(btn.dataset.userDel)}`, { method: 'DELETE' });
    showToast(lang === 'zh' ? '管理员账号已删除。' : 'Admin user deleted.');
    await loadTab('users');
  } catch (err) { showToast(err.message); }
});

$('verify-audit-btn').addEventListener('click', async () => {
  try {
    const r = await api('/admin/api/audit/verify');
    const b = $('audit-verify-banner');
    b.className = `alert ${r.valid ? 'ok' : 'error'}`;
    b.textContent = r.valid
      ? (lang === 'zh' ? `审计链校验通过，共 ${r.checked_entries} 条连续记录完整无篡改。` : `Chain verified OK across ${r.checked_entries} sequential entries.`)
      : (lang === 'zh' ? `检测到审计链篡改！起始序号 ${r.first_invalid_sequence}: ${r.reason}` : `Chain TAMPER DETECTED at sequence ${r.first_invalid_sequence}: ${r.reason}`);
    b.classList.remove('hidden');
  } catch (err) { showToast(err.message); }
});

applyI18n();
// Check existing HttpOnly session on boot
api('/admin/api/auth/me').then(enterApp).catch(() => {});
