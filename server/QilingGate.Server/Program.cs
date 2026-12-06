using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using QilingGate.Domain;
using QilingGate.Server;
using QilingGate.Signing;
using QilingGate.Storage;

var options = ServerOptions.FromEnvironment();
var generatedDevPepper = false;
if (string.IsNullOrWhiteSpace(options.PepperSpec))
{
    var devKey = RandomNumberGenerator.GetBytes(32);
    options.PepperSpec = "base64:" + Convert.ToBase64String(devKey);
    generatedDevPepper = true;
}

var generatedAdminPassword = false;
if (string.IsNullOrWhiteSpace(options.BootstrapAdminPassword))
{
    options.BootstrapAdminPassword = KeyHasher.GenerateOpaqueToken("adm", 12);
    generatedAdminPassword = true;
}

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(options.ListenUrl);
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower;
    o.SerializerOptions.DictionaryKeyPolicy = JsonNamingPolicy.SnakeCaseLower;
});

var clock = TimeProvider.System;
var hasher = KeyHasher.FromConfig(options.PepperSpec);

IGateStore store = options.StorageProvider switch
{
    "sqlite" => new SqliteGateStore(options.SqlitePath),
    "postgres" or "postgresql" => new PostgresGateStore(
        options.PostgresConnectionString ?? throw new InvalidOperationException("QILING_POSTGRES_DSN is required when QILING_STORAGE=postgres.")),
    _ => throw new InvalidOperationException($"Unsupported QILING_STORAGE provider: {options.StorageProvider}"),
};

ISignerAdapter rawSigner;
if (options.SignerProvider == "vault")
{
    var vaultAddr = options.VaultAddress ?? throw new InvalidOperationException("QILING_VAULT_ADDR is required when QILING_SIGNER=vault.");
    var vaultToken = options.VaultToken ?? throw new InvalidOperationException("QILING_VAULT_TOKEN is required when QILING_SIGNER=vault.");
    rawSigner = new VaultTransitSigner(new HttpClient(), new Uri(vaultAddr), vaultToken, options.VaultKeyName, options.VaultMount);
}
else
{
    var wrapKey = LocalEd25519Signer.DeriveWrapKeyFromPepperSpec(options.PepperSpec);
    rawSigner = new LocalEd25519Signer(options.KeyringPath, wrapKey, clock);
}

var signer = new CachedSignerAdapter(
    rawSigner,
    TimeSpan.FromSeconds(Math.Max(10, options.SignerCacheTtlSeconds)),
    TimeSpan.FromSeconds(Math.Max(10, options.SignerNegativeCacheTtlSeconds)),
    clock: clock);

var metrics = new GateMetrics();
var webhookHttp = new HttpClient();
var webhooks = new WebhookDispatcher(store, webhookHttp, clock);
var engine = new LicensingEngine(store, signer, hasher, options, clock, webhooks);

builder.Services.AddRateLimiter(rl =>
{
    rl.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    rl.OnRejected = async (ctx, ct) =>
    {
        metrics.IncRateLimited();
        ctx.HttpContext.Response.ContentType = "application/json; charset=utf-8";
        await ctx.HttpContext.Response.WriteAsync("{\"error\":\"rate_limit_exceeded\"}", ct);
    };
    rl.AddPolicy("auth", httpCtx =>
    {
        var ip = httpCtx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter($"auth:{ip}", _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = options.RateLimitAuthPerMinute,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        });
    });
    rl.AddPolicy("public", httpCtx =>
    {
        var ip = httpCtx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter($"pub:{ip}", _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = options.RateLimitPublicPerMinute,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        });
    });
});

builder.Services.AddSingleton(options);
builder.Services.AddSingleton(clock);
builder.Services.AddSingleton(hasher);
builder.Services.AddSingleton(store);
builder.Services.AddSingleton<ISignerAdapter>(signer);
builder.Services.AddSingleton(metrics);
builder.Services.AddSingleton(webhooks);
builder.Services.AddSingleton(engine);
builder.Services.AddHostedService<BackgroundSweeperService>();

var app = builder.Build();

await store.InitializeAsync();
var bootNow = clock.GetUtcNow().ToUnixTimeSeconds();
var defaultTenant = await store.EnsureTenantAsync(options.DefaultTenantSlug, options.DefaultTenantName, bootNow);
var adminUser = options.BootstrapAdminUser ?? "admin";
var existingAdmin = await store.GetAdminUserByUsernameAsync(adminUser);
if (existingAdmin is null)
{
    await store.EnsureAdminUserAsync(defaultTenant.Id, adminUser, PasswordHasher.Hash(options.BootstrapAdminPassword), "owner", bootNow);
    app.Logger.LogInformation("Bootstrapped admin user '{User}' for tenant '{Tenant}'.", adminUser, defaultTenant.Slug);
    if (generatedAdminPassword)
        app.Logger.LogWarning("Ephemeral bootstrap admin password (set QILING_ADMIN_PASSWORD in production): {Password}", options.BootstrapAdminPassword);
}
if (generatedDevPepper)
    app.Logger.LogWarning("Using ephemeral QILING_PEPPER (dev only). Set QILING_PEPPER=base64:... before deploying so hashes survive restarts.");

// Security headers middleware
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["Cache-Control"] = ctx.Request.Path.StartsWithSegments("/admin/api") || ctx.Request.Path.StartsWithSegments("/v2")
        ? "no-store"
        : "no-cache";
    await next();
});

app.UseRateLimiter();
app.UseDefaultFiles();
app.UseStaticFiles();

const string AdminCookieName = "qg_admin";
const string ServiceVersion = "0.2.0";

static IResult ToResult<T>(ApiOutcome<T> o) =>
    o.Ok ? Results.Json(o.Data, statusCode: o.StatusCode) : Results.Json(new { error = o.Error }, statusCode: o.StatusCode);

async Task<(AdminSession? Session, IResult? Error)> RequireAdminAsync(
    HttpContext ctx, bool requireCsrf, bool requireStepUp = false, string minRole = AdminRoles.Auditor)
{
    if (!ctx.Request.Cookies.TryGetValue(AdminCookieName, out var rawToken) || string.IsNullOrWhiteSpace(rawToken))
        return (null, Results.Json(new { error = "unauthorized" }, statusCode: 401));

    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    // Strictly read-only lookup: forged/expired cookies NEVER trigger DB DELETE/UPDATE!
    var tokenHash = hasher.HashAdminSessionToken(rawToken);
    var sess = await store.GetAdminSessionByTokenHashAsync(tokenHash, now, ctx.RequestAborted);
    if (sess is null)
        return (null, Results.Json(new { error = "unauthorized" }, statusCode: 401));

    if (!AdminRoles.Satisfies(sess.Role, minRole))
        return (null, Results.Json(new { error = "insufficient_role", required_role = minRole }, statusCode: 403));

    if (requireCsrf)
    {
        var hdr = ctx.Request.Headers["X-QG-CSRF"].FirstOrDefault();
        if (!ConstantTime.EqualsUtf8(sess.CsrfToken, hdr))
            return (null, Results.Json(new { error = "csrf_token_invalid" }, statusCode: 403));
    }

    if (requireStepUp && TimePolicy.IsExpired(sess.StepUpExpiresAtUnix, now))
        return (null, Results.Json(new { error = "step_up_required", step_up_ttl_seconds = options.AdminStepUpTtlSeconds }, statusCode: 428));

    return (sess, null);
}

// ---- Health, Metrics & Interactive API Docs ----
app.MapGet("/healthz", async (CancellationToken ct) =>
{
    var primary = await signer.GetPrimaryKeyAsync(ct);
    return Results.Ok(new
    {
        status = "ok",
        service = "qiling-gate",
        version = ServiceVersion,
        storage = store.ProviderName,
        signer = options.SignerProvider,
        active_key_id = primary.KeyId,
        server_unix = clock.GetUtcNow().ToUnixTimeSeconds(),
    });
});

app.MapGet("/metrics", (HttpContext ctx) =>
{
    if (!string.IsNullOrWhiteSpace(options.MetricsBearerToken))
    {
        var auth = ctx.Request.Headers.Authorization.FirstOrDefault() ?? string.Empty;
        var presented = auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : string.Empty;
        if (!ConstantTime.EqualsUtf8(presented, options.MetricsBearerToken))
            return Results.Json(new { error = "unauthorized" }, statusCode: 401);
    }
    var body = metrics.RenderPrometheus(signer.InnerPublicKeyLookups, store.ProviderName, ServiceVersion);
    return Results.Text(body, "text/plain; version=0.0.4; charset=utf-8");
});

app.MapGet("/openapi/v1.json", () => Results.Text(OpenApiDocumentBuilder.Json, "application/json; charset=utf-8"));

app.MapGet("/docs", () => Results.Text("""
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QilingGate API Reference</title>
<style>body{font:14px/1.6 system-ui,sans-serif;max-width:920px;margin:32px auto;padding:0 20px;color:#0f172a;background:#f8fafc}
h1{margin:0 0 4px}code{font-family:ui-monospace,Consolas,monospace;background:#e2e8f0;padding:2px 6px;border-radius:4px}
.ep{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 16px;margin:10px 0;display:flex;gap:12px;align-items:baseline}
.m{font-weight:700;font-size:12px;padding:2px 8px;border-radius:6px;text-transform:uppercase;color:#fff}
.get{background:#2563eb}.post{background:#16a34a}.put{background:#d97706}.delete{background:#dc2626}</style>
</head><body><h1>QilingGate API Reference</h1>
<p>OpenAPI 3.1 JSON: <a href="/openapi/v1.json">/openapi/v1.json</a> · <a href="/">Admin Console</a> · <a href="/metrics">Prometheus /metrics</a></p>
<div id="list">Loading…</div>
<script>fetch('/openapi/v1.json').then(r=>r.json()).then(spec=>{const el=document.getElementById('list');el.innerHTML='';
for(const[p,ops]of Object.entries(spec.paths)){for(const[m,info]of Object.entries(ops)){
const d=document.createElement('div');d.className='ep';
d.innerHTML=`<span class="m ${m}">${m}</span><code>${p}</code><span>${info.summary||''}</span>`;el.appendChild(d);}}});</script>
</body></html>
""", "text/html; charset=utf-8"));

// ---- Public Protocol v2 ----
app.MapGet("/v2/jwks", async (CancellationToken ct) =>
{
    var keys = await signer.ListKeysAsync(ct);
    return Results.Ok(new
    {
        keys = keys.Where(k => k.IsVerifyEnabled).Select(k => new
        {
            kid = k.KeyId,
            alg = k.Algorithm,
            kty = "OKP",
            crv = "Ed25519",
            x = k.PublicKeyBase64Url,
            primary = k.IsPrimary,
            created_at_unix = k.CreatedAtUnix,
            retired_at_unix = k.RetiredAtUnix,
        }),
        server_unix = clock.GetUtcNow().ToUnixTimeSeconds(),
    });
});

app.MapPost("/v2/challenges", async (ChallengeReq req, CancellationToken ct) =>
{
    var res = await engine.IssueChallengeAsync(req.Tenant ?? options.DefaultTenantSlug, req.Purpose, req.DeviceKeyId, ct);
    if (res.Ok) metrics.IncChallenge();
    return ToResult(res);
}).RequireRateLimiting("public");

app.MapPost("/v2/leases/activate", async (ActivateReq req, CancellationToken ct) =>
{
    var res = await engine.ActivateAsync(new ActivateCommand(
        req.Tenant ?? options.DefaultTenantSlug, req.ProductCode, req.LicenseKey,
        req.ClientBuild ?? "", req.FingerprintLabel ?? "",
        req.ChallengeId, req.Nonce, req.DevicePublicKey, req.TimestampUnix, req.Signature), ct);
    metrics.IncActivation(res.Ok);
    return ToResult(res);
}).RequireRateLimiting("public");

app.MapPost("/v2/leases/renew", async (RenewReq req, CancellationToken ct) =>
{
    var res = await engine.RenewAsync(new RenewCommand(
        req.Tenant ?? options.DefaultTenantSlug, req.LeaseId, req.RefreshToken,
        req.ClientBuild ?? "", req.ChallengeId, req.Nonce, req.DevicePublicKey, req.TimestampUnix, req.Signature), ct);
    if (res.Ok && res.Data is not null)
    {
        if (res.Data.IdempotentReplay) metrics.IncRenewalIdempotent();
        else metrics.IncRenewalOk();
    }
    else if (res.Error == "refresh_token_reused") metrics.IncRenewalReplay();
    else metrics.IncRenewalDenied();
    return ToResult(res);
}).RequireRateLimiting("public");

app.MapPost("/v2/leases/deactivate", async (DeactivateReq req, CancellationToken ct) =>
{
    var res = await engine.DeactivateAsync(new DeactivateCommand(
        req.Tenant ?? options.DefaultTenantSlug, req.LeaseId,
        req.ChallengeId, req.Nonce, req.DevicePublicKey, req.TimestampUnix, req.Signature), ct);
    if (res.Ok) metrics.IncDeactivation();
    return ToResult(res);
}).RequireRateLimiting("public");

app.MapPost("/v2/leases/verify-offline", async (VerifyOfflineReq req, CancellationToken ct) =>
{
    var (valid, err, payload) = await engine.VerifySignedLeaseStatelessAsync(req.Envelope, null, ct);
    return valid
        ? Results.Ok(new { valid = true, payload, server_unix = clock.GetUtcNow().ToUnixTimeSeconds() })
        : Results.Json(new { valid = false, error = err }, statusCode: 401);
}).RequireRateLimiting("public");

app.MapPost("/v2/actions/artifact-grants", async (ArtifactGrantReq req, CancellationToken ct) =>
{
    var res = await engine.IssueArtifactGrantAsync(new ArtifactGrantCommand(
        req.Tenant ?? options.DefaultTenantSlug, req.LeaseEnvelope, req.ArtifactPath,
        req.ArtifactSha256Hex, req.OneShot, req.TtlSeconds,
        req.ChallengeId, req.Nonce, req.DevicePublicKey, req.TimestampUnix, req.Signature), ct);
    if (!res.Ok && res.StatusCode == 403) metrics.IncLiveAuthDenial();
    return ToResult(res);
}).RequireRateLimiting("public");

app.MapPost("/v2/actions/content-keys", async (ContentKeyReq req, CancellationToken ct) =>
{
    var res = await engine.IssueContentKeyEnvelopeAsync(new ContentKeyCommand(
        req.Tenant ?? options.DefaultTenantSlug, req.LeaseEnvelope,
        req.RecipientEcdhPublicKeySpki, req.ContentKeyBase64Url,
        req.ChallengeId, req.Nonce, req.DevicePublicKey, req.TimestampUnix, req.Signature), ct);
    if (!res.Ok && res.StatusCode == 403) metrics.IncLiveAuthDenial();
    return ToResult(res);
}).RequireRateLimiting("public");

app.MapPost("/v2/actions/offline-checkout", async (OfflineCheckoutReq req, CancellationToken ct) =>
{
    var res = await engine.CheckoutOfflineLicenseAsync(new OfflineCheckoutCommand(
        req.Tenant ?? options.DefaultTenantSlug, req.LeaseEnvelope, req.DurationSeconds,
        req.ChallengeId, req.Nonce, req.DevicePublicKey, req.TimestampUnix, req.Signature), ct);
    if (!res.Ok && res.StatusCode == 403) metrics.IncLiveAuthDenial();
    return ToResult(res);
}).RequireRateLimiting("public");

// ---- Generic Inbound Commerce/Provisioning Webhook ----
app.MapPost("/v2/hooks/provision", async (HttpContext ctx, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(options.InboundProvisionWebhookSecret))
        return Results.Json(new { error = "inbound_webhook_not_configured" }, statusCode: 503);

    using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8);
    var rawBody = await reader.ReadToEndAsync(ct);
    var tsHeader = ctx.Request.Headers["X-QG-Timestamp"].FirstOrDefault();
    var sigHeader = ctx.Request.Headers["X-QG-Signature"].FirstOrDefault();
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    if (!long.TryParse(tsHeader, out var ts) || !WebhookDispatcher.VerifyHmacSignature(options.InboundProvisionWebhookSecret, ts, rawBody, sigHeader, now))
    {
        metrics.IncWebhookGeneric(false);
        return Results.Json(new { error = "invalid_webhook_signature" }, statusCode: 401);
    }

    ProvisionHookReq? req;
    try { req = JsonSerializer.Deserialize<ProvisionHookReq>(rawBody, new JsonSerializerOptions(JsonSerializerDefaults.Web) { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower }); }
    catch (JsonException) { return Results.Json(new { error = "invalid_json" }, statusCode: 400); }
    if (req is null) return Results.Json(new { error = "empty_payload" }, statusCode: 400);

    var tenant = await store.GetTenantBySlugAsync(req.Tenant ?? options.DefaultTenantSlug, ct);
    if (tenant is null) return Results.Json(new { error = "tenant_not_found" }, statusCode: 404);

    if (string.Equals(req.Action, "issue", StringComparison.OrdinalIgnoreCase))
    {
        var prod = await store.GetProductByCodeAsync(tenant.Id, req.ProductCode ?? "", ct);
        if (prod is null) return Results.Json(new { error = "product_not_found" }, statusCode: 404);
        var (plain, prefix) = KeyHasher.GenerateLicenseKey(prod.Code);
        var exp = req.DurationDays > 0 ? now + req.DurationDays * 86_400L : (long?)null;
        var lic = new License(
            RelationalGateStore.NewId("lic"), tenant.Id, prod.Id,
            hasher.HashLicenseKey(plain), prefix, req.Label ?? "webhook-order",
            LicenseStatus.Active, Math.Max(1, req.MaxSeats ?? prod.DefaultMaxSeats),
            prod.DefaultLeaseTtlSeconds, prod.DefaultGraceSeconds, 1, exp,
            req.ExternalOrderId is null ? "{}" : JsonSerializer.Serialize(new { external_order_id = req.ExternalOrderId }),
            now, now);
        await store.CreateLicenseAsync(lic, ct);
        await store.AppendAuditAsync(tenant.Id, "webhook", "provision", "license.issued", "license", lic.Id, lic.MetadataJson, now, ct);
        metrics.IncWebhookGeneric(true);
        return Results.Ok(new { license_id = lic.Id, license_key = plain, key_prefix = prefix, expires_at_unix = exp });
    }
    if (string.Equals(req.Action, "revoke", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(req.LicenseId))
    {
        var updated = await store.SetLicenseStatusAsync(tenant.Id, req.LicenseId, LicenseStatus.Revoked, true, now, ct);
        if (updated is null) return Results.Json(new { error = "license_not_found" }, statusCode: 404);
        await store.AppendAuditAsync(tenant.Id, "webhook", "provision", "license.revoked", "license", updated.Id, "{}", now, ct);
        metrics.IncWebhookGeneric(true);
        return Results.Ok(new { license_id = updated.Id, status = "revoked", session_epoch = updated.SessionEpoch });
    }
    if (string.Equals(req.Action, "suspend", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(req.LicenseId))
    {
        var updated = await store.SetLicenseStatusAsync(tenant.Id, req.LicenseId, LicenseStatus.Suspended, true, now, ct);
        if (updated is null) return Results.Json(new { error = "license_not_found" }, statusCode: 404);
        await store.AppendAuditAsync(tenant.Id, "webhook", "provision", "license.suspended", "license", updated.Id, "{}", now, ct);
        metrics.IncWebhookGeneric(true);
        return Results.Ok(new { license_id = updated.Id, status = "suspended", session_epoch = updated.SessionEpoch });
    }

    metrics.IncWebhookGeneric(false);
    return Results.Json(new { error = "unsupported_action" }, statusCode: 400);
}).RequireRateLimiting("public");

// ---- Native Stripe Webhook Adapter (constant-time t/v1 HMAC verification) ----
app.MapPost("/v2/hooks/stripe", async (HttpContext ctx, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(options.StripeWebhookSecret))
        return Results.Json(new { error = "stripe_webhook_not_configured" }, statusCode: 503);

    using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8);
    var rawBody = await reader.ReadToEndAsync(ct);
    var sigHeader = ctx.Request.Headers["Stripe-Signature"].FirstOrDefault();
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    if (!WebhookDispatcher.VerifyStripeSignature(options.StripeWebhookSecret, rawBody, sigHeader, now))
    {
        metrics.IncWebhookStripe(false);
        return Results.Json(new { error = "invalid_stripe_signature" }, statusCode: 401);
    }

    JsonDocument doc;
    try { doc = JsonDocument.Parse(rawBody); }
    catch (JsonException) { metrics.IncWebhookStripe(false); return Results.Json(new { error = "invalid_json" }, statusCode: 400); }

    using (doc)
    {
        var root = doc.RootElement;
        var evType = root.TryGetProperty("type", out var tEl) ? tEl.GetString() ?? "" : "";
        var evId = root.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
        if (!root.TryGetProperty("data", out var dataEl) || !dataEl.TryGetProperty("object", out var objEl))
            return Results.Ok(new { ignored = true, event_type = evType });

        static string? Meta(JsonElement o, string key) =>
            o.TryGetProperty("metadata", out var m) && m.ValueKind == JsonValueKind.Object && m.TryGetProperty(key, out var v) ? v.GetString() : null;

        var tenantSlug = Meta(objEl, "tenant") ?? options.DefaultTenantSlug;
        var tenant = await store.GetTenantBySlugAsync(tenantSlug, ct);
        if (tenant is null) { metrics.IncWebhookStripe(false); return Results.Json(new { error = "tenant_not_found" }, statusCode: 404); }

        if (evType == "checkout.session.completed")
        {
            var prodCode = Meta(objEl, "product_code");
            if (string.IsNullOrWhiteSpace(prodCode))
                return Results.Ok(new { ignored = true, reason = "missing_product_code_metadata" });
            var prod = await store.GetProductByCodeAsync(tenant.Id, prodCode, ct);
            if (prod is null) { metrics.IncWebhookStripe(false); return Results.Json(new { error = "product_not_found" }, statusCode: 404); }

            var days = int.TryParse(Meta(objEl, "duration_days"), out var d) ? d : 0;
            var seats = int.TryParse(Meta(objEl, "max_seats"), out var s) && s > 0 ? s : prod.DefaultMaxSeats;
            var label = Meta(objEl, "label") ?? $"stripe:{evId}";
            var (plain, prefix) = KeyHasher.GenerateLicenseKey(prod.Code);
            var exp = days > 0 ? now + days * 86_400L : (long?)null;
            var metaJson = JsonSerializer.Serialize(new { provider = "stripe", stripe_event_id = evId });
            var lic = new License(
                RelationalGateStore.NewId("lic"), tenant.Id, prod.Id,
                hasher.HashLicenseKey(plain), prefix, label,
                LicenseStatus.Active, seats, prod.DefaultLeaseTtlSeconds, prod.DefaultGraceSeconds,
                1, exp, metaJson, now, now);
            await store.CreateLicenseAsync(lic, ct);
            await store.AppendAuditAsync(tenant.Id, "webhook", "stripe", "license.issued", "license", lic.Id, metaJson, now, ct);
            metrics.IncWebhookStripe(true);
            return Results.Ok(new { action = "issued", license_id = lic.Id, license_key = plain, key_prefix = prefix, expires_at_unix = exp });
        }

        if (evType is "charge.refunded" or "customer.subscription.deleted")
        {
            var licId = Meta(objEl, "license_id");
            if (string.IsNullOrWhiteSpace(licId))
                return Results.Ok(new { ignored = true, reason = "missing_license_id_metadata" });
            var updated = await store.SetLicenseStatusAsync(tenant.Id, licId, LicenseStatus.Revoked, true, now, ct);
            if (updated is null) { metrics.IncWebhookStripe(false); return Results.Json(new { error = "license_not_found" }, statusCode: 404); }
            await store.AppendAuditAsync(tenant.Id, "webhook", "stripe", "license.revoked", "license", updated.Id, JsonSerializer.Serialize(new { stripe_event = evType, stripe_event_id = evId }), now, ct);
            metrics.IncWebhookStripe(true);
            return Results.Ok(new { action = "revoked", license_id = updated.Id, session_epoch = updated.SessionEpoch });
        }

        metrics.IncWebhookStripe(true);
        return Results.Ok(new { ignored = true, event_type = evType });
    }
}).RequireRateLimiting("public");

// ---- Admin Authentication (HttpOnly cookie + in-memory CSRF + bounded Step-Up TTL) ----
app.MapPost("/admin/api/auth/login", async (HttpContext ctx, LoginReq req, CancellationToken ct) =>
{
    var user = await store.GetAdminUserByUsernameAsync(req.Username ?? "", ct);
    if (user is null || !PasswordHasher.Verify(req.Password ?? "", user.PasswordHash))
        return Results.Json(new { error = "invalid_credentials" }, statusCode: 401);

    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var rawToken = KeyHasher.GenerateOpaqueToken("adm", 32);
    var csrf = Base64Url.Encode(RandomNumberGenerator.GetBytes(24));
    var stepUpTtl = TimePolicy.ClampStepUpTtl(options.AdminStepUpTtlSeconds);
    var session = new AdminSession(
        RelationalGateStore.NewId("ases"),
        user.TenantId,
        user.Id,
        user.Username,
        user.Role,
        hasher.HashAdminSessionToken(rawToken),
        csrf,
        now,
        now + options.AdminSessionTtlSeconds,
        now + stepUpTtl);
    await store.CreateAdminSessionAsync(session, ct);
    await store.AppendAuditAsync(user.TenantId, "admin", user.Username, "admin.login", "session", session.Id, "{}", now, ct);

    ctx.Response.Cookies.Append(AdminCookieName, rawToken, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Secure = !options.AllowInsecureCookies || ctx.Request.IsHttps,
        Path = "/admin/api",
        MaxAge = TimeSpan.FromSeconds(options.AdminSessionTtlSeconds),
    });

    return Results.Ok(new
    {
        username = user.Username,
        role = user.Role,
        tenant_id = user.TenantId,
        csrf_token = csrf,
        expires_at_unix = session.ExpiresAtUnix,
        step_up_expires_at_unix = session.StepUpExpiresAtUnix,
        step_up_ttl_seconds = stepUpTtl,
    });
}).RequireRateLimiting("auth");

app.MapGet("/admin/api/auth/me", async (HttpContext ctx) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: false);
    if (err is not null || sess is null) return err!;
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    return Results.Ok(new
    {
        username = sess.Username,
        role = sess.Role,
        tenant_id = sess.TenantId,
        csrf_token = sess.CsrfToken,
        expires_at_unix = sess.ExpiresAtUnix,
        step_up_expires_at_unix = sess.StepUpExpiresAtUnix,
        step_up_active = !TimePolicy.IsExpired(sess.StepUpExpiresAtUnix, now),
    });
});

app.MapPost("/admin/api/auth/step-up", async (HttpContext ctx, StepUpReq req, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true);
    if (err is not null || sess is null) return err!;
    var user = await store.GetAdminUserByUsernameAsync(sess.Username, ct);
    if (user is null || !PasswordHasher.Verify(req.Password ?? "", user.PasswordHash))
        return Results.Json(new { error = "invalid_credentials" }, statusCode: 401);

    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var ttl = TimePolicy.ClampStepUpTtl(options.AdminStepUpTtlSeconds);
    var newExp = now + ttl;
    await store.ExtendAdminStepUpAsync(sess.Id, newExp, ct);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "admin.step_up", "session", sess.Id, JsonSerializer.Serialize(new { ttl_seconds = ttl }), now, ct);
    return Results.Ok(new { step_up_expires_at_unix = newExp, step_up_ttl_seconds = ttl });
}).RequireRateLimiting("auth");

app.MapPost("/admin/api/auth/logout", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true);
    if (err is not null || sess is null) return err!;
    await store.DeleteAdminSessionAsync(sess.Id, ct);
    ctx.Response.Cookies.Delete(AdminCookieName, new CookieOptions { Path = "/admin/api" });
    return Results.Ok(new { logged_out = true });
});

// ---- Admin Resources ----
app.MapGet("/admin/api/dashboard", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var stats = await store.GetDashboardStatsAsync(sess.TenantId, now, ct);
    var tenant = await store.GetTenantByIdAsync(sess.TenantId, ct);
    var primary = await signer.GetPrimaryKeyAsync(ct);
    return Results.Ok(new { tenant, stats, storage = store.ProviderName, signer = options.SignerProvider, active_key_id = primary.KeyId, server_unix = now });
});

app.MapGet("/admin/api/products", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    return Results.Ok(new { items = await store.ListProductsAsync(sess.TenantId, ct) });
});

app.MapPost("/admin/api/products", async (HttpContext ctx, CreateProductReq req, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, true, minRole: AdminRoles.Operator);
    if (err is not null || sess is null) return err!;
    if (string.IsNullOrWhiteSpace(req.Code) || string.IsNullOrWhiteSpace(req.Name))
        return Results.Json(new { error = "code_and_name_required" }, statusCode: 400);
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var prod = new Product(
        RelationalGateStore.NewId("prd"), sess.TenantId, req.Code.Trim().ToLowerInvariant(), req.Name.Trim(),
        Math.Max(1, req.DefaultMaxSeats <= 0 ? 1 : req.DefaultMaxSeats),
        Math.Clamp(req.DefaultLeaseTtlSeconds <= 0 ? 3600 : req.DefaultLeaseTtlSeconds, 60, 86_400 * 30),
        Math.Clamp(req.DefaultGraceSeconds < 0 ? 300 : req.DefaultGraceSeconds, 0, 86_400 * 7),
        req.AcceptedBuilds ?? Array.Empty<string>(),
        req.RequireBuildAllowlist, now, now);
    try
    {
        var created = await store.CreateProductAsync(prod, ct);
        await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "product.created", "product", created.Id, JsonSerializer.Serialize(new { code = created.Code }), now, ct);
        return Results.Json(created, statusCode: 201);
    }
    catch
    {
        return Results.Json(new { error = "product_code_already_exists" }, statusCode: 409);
    }
});

app.MapPut("/admin/api/products/{id}", async (HttpContext ctx, string id, UpdateProductReq req, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, true, minRole: AdminRoles.Operator);
    if (err is not null || sess is null) return err!;
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var updated = await store.UpdateProductAsync(
        sess.TenantId, id, req.Name,
        Math.Max(1, req.DefaultMaxSeats), Math.Clamp(req.DefaultLeaseTtlSeconds, 60, 86_400 * 30),
        Math.Clamp(req.DefaultGraceSeconds, 0, 86_400 * 7),
        req.AcceptedBuilds ?? Array.Empty<string>(), req.RequireBuildAllowlist, now, ct);
    if (updated is null) return Results.Json(new { error = "product_not_found" }, statusCode: 404);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "product.updated", "product", updated.Id, JsonSerializer.Serialize(new { builds = updated.AcceptedBuilds.Count, require_allowlist = updated.RequireBuildAllowlist }), now, ct);
    return Results.Ok(updated);
});

app.MapGet("/admin/api/licenses", async (HttpContext ctx, string? product_id, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    return Results.Ok(new { items = await store.ListLicensesAsync(sess.TenantId, product_id, 200, ct) });
});

app.MapPost("/admin/api/licenses", async (HttpContext ctx, CreateLicensesReq req, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, true, minRole: AdminRoles.Operator);
    if (err is not null || sess is null) return err!;
    var prod = await store.GetProductByIdAsync(sess.TenantId, req.ProductId ?? "", ct);
    if (prod is null) return Results.Json(new { error = "product_not_found" }, statusCode: 404);

    var count = Math.Clamp(req.Count <= 0 ? 1 : req.Count, 1, 100);
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var exp = req.DurationDays is > 0 ? now + req.DurationDays.Value * 86_400L : (long?)null;
    var created = new List<object>(count);

    for (var i = 0; i < count; i++)
    {
        var (plain, prefix) = KeyHasher.GenerateLicenseKey(req.KeyPrefixTag ?? prod.Code);
        var lic = new License(
            RelationalGateStore.NewId("lic"), sess.TenantId, prod.Id,
            hasher.HashLicenseKey(plain), prefix, req.Label?.Trim() ?? "",
            LicenseStatus.Active,
            Math.Max(1, req.MaxSeats ?? prod.DefaultMaxSeats),
            Math.Clamp(req.LeaseTtlSeconds ?? prod.DefaultLeaseTtlSeconds, 60, 86_400 * 30),
            Math.Clamp(req.GraceSeconds ?? prod.DefaultGraceSeconds, 0, 86_400 * 7),
            1, exp, "{}", now, now);
        await store.CreateLicenseAsync(lic, ct);
        created.Add(new { id = lic.Id, license_key = plain, key_prefix = prefix, max_seats = lic.MaxSeats, expires_at_unix = lic.ExpiresAtUnix, label = lic.Label });
    }

    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "license.batch_created", "product", prod.Id, JsonSerializer.Serialize(new { count, label = req.Label ?? "" }), now, ct);
    return Results.Json(new { count = created.Count, items = created }, statusCode: 201);
});

app.MapPost("/admin/api/licenses/{id}/status", async (HttpContext ctx, string id, SetLicenseStatusReq req, CancellationToken ct) =>
{
    if (!Enum.TryParse<LicenseStatus>(req.Status, true, out var status))
        return Results.Json(new { error = "invalid_status" }, statusCode: 400);
    var sensitive = status is LicenseStatus.Revoked or LicenseStatus.Suspended;
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: sensitive, minRole: AdminRoles.Operator);
    if (err is not null || sess is null) return err!;

    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var updated = await store.SetLicenseStatusAsync(sess.TenantId, id, status, bumpSessionEpoch: sensitive, now, ct);
    if (updated is null) return Results.Json(new { error = "license_not_found" }, statusCode: 404);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, $"license.status_{status.ToString().ToLowerInvariant()}", "license", id, JsonSerializer.Serialize(new { session_epoch = updated.SessionEpoch }), now, ct);
    return Results.Ok(updated);
});

app.MapPost("/admin/api/licenses/{id}/revoke-sessions", async (HttpContext ctx, string id, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: true, minRole: AdminRoles.Operator);
    if (err is not null || sess is null) return err!;
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var revoked = await store.RevokeAllSessionsForLicenseAsync(sess.TenantId, id, bumpSessionEpoch: true, now, ct);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "license.sessions_revoked_all", "license", id, JsonSerializer.Serialize(new { count = revoked }), now, ct);
    return Results.Ok(new { license_id = id, revoked_sessions = revoked });
});

app.MapGet("/admin/api/devices", async (HttpContext ctx, string? license_id, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    return Results.Ok(new { items = await store.ListDevicesAsync(sess.TenantId, license_id, 200, ct) });
});

app.MapPost("/admin/api/devices/{id}/{actionName}", async (HttpContext ctx, string id, string actionName, CancellationToken ct) =>
{
    var targetStatus = actionName.ToLowerInvariant() switch
    {
        "unbind" => (DeviceStatus?)DeviceStatus.Unbound,
        "ban" => DeviceStatus.Banned,
        "restore" => DeviceStatus.Active,
        _ => null,
    };
    if (targetStatus is null) return Results.Json(new { error = "invalid_action" }, statusCode: 400);

    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: targetStatus == DeviceStatus.Banned, minRole: AdminRoles.Operator);
    if (err is not null || sess is null) return err!;
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var updated = await store.SetDeviceStatusAsync(sess.TenantId, id, targetStatus.Value, now, ct);
    if (updated is null) return Results.Json(new { error = "device_not_found" }, statusCode: 404);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, $"device.{actionName.ToLowerInvariant()}", "device", id, JsonSerializer.Serialize(new { license_id = updated.LicenseId, epoch_preserved = true }), now, ct);
    return Results.Ok(updated);
});

app.MapGet("/admin/api/sessions", async (HttpContext ctx, bool? active_only, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    return Results.Ok(new { items = await store.ListSessionsAsync(sess.TenantId, null, active_only == true, now, 200, ct) });
});

app.MapPost("/admin/api/sessions/sweep", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, true, minRole: AdminRoles.Operator);
    if (err is not null || sess is null) return err!;
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var expiredSessions = await store.SweepExpiredSessionsAsync(now, ct);
    var purgedChallenges = await store.PurgeExpiredChallengesAsync(now, ct);
    return Results.Ok(new { expired_sessions = expiredSessions, purged_challenges = purgedChallenges });
});

app.MapGet("/admin/api/keys", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    return Results.Ok(new { items = await signer.ListKeysAsync(ct) });
});

app.MapPost("/admin/api/keys/rotate", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: true, minRole: AdminRoles.Owner);
    if (err is not null || sess is null) return err!;
    var rotated = await signer.RotateKeyAsync(ct);
    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "signing_key.rotated", "signing_key", rotated.KeyId, JsonSerializer.Serialize(new { algorithm = rotated.Algorithm }), now, ct);
    return Results.Ok(rotated);
});

app.MapGet("/admin/api/webhooks", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    var list = await store.ListWebhooksAsync(sess.TenantId, ct);
    return Results.Ok(new { items = list.Select(w => new { w.Id, w.Name, w.Url, w.Events, w.Enabled, w.CreatedAtUnix, secret_hint = w.SigningSecret[..Math.Min(8, w.SigningSecret.Length)] + "****" }) });
});

app.MapPost("/admin/api/webhooks", async (HttpContext ctx, CreateWebhookReq req, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: true, minRole: AdminRoles.Owner);
    if (err is not null || sess is null) return err!;
    if (string.IsNullOrWhiteSpace(req.Name) || !Uri.TryCreate(req.Url, UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
        return Results.Json(new { error = "invalid_webhook_parameters" }, statusCode: 400);

    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var secret = KeyHasher.GenerateOpaqueToken("whsec", 24);
    var created = await store.CreateWebhookAsync(new WebhookEndpoint(
        RelationalGateStore.NewId("whk"), sess.TenantId, req.Name.Trim(), uri.ToString(),
        secret, req.Events is { Count: > 0 } ? req.Events : new[] { "*" }, true, now), ct);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "webhook.created", "webhook", created.Id, JsonSerializer.Serialize(new { url = created.Url }), now, ct);
    return Results.Json(new { created.Id, created.Name, created.Url, created.Events, signing_secret = secret, created.CreatedAtUnix }, statusCode: 201);
});

app.MapDelete("/admin/api/webhooks/{id}", async (HttpContext ctx, string id, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: true, minRole: AdminRoles.Owner);
    if (err is not null || sess is null) return err!;
    var ok = await store.DeleteWebhookAsync(sess.TenantId, id, ct);
    if (!ok) return Results.Json(new { error = "webhook_not_found" }, statusCode: 404);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "webhook.deleted", "webhook", id, "{}", clock.GetUtcNow().ToUnixTimeSeconds(), ct);
    return Results.Ok(new { deleted = true });
});

app.MapGet("/admin/api/webhooks/deliveries", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    return Results.Ok(new { items = await store.ListWebhookDeliveriesAsync(sess.TenantId, 100, ct) });
});

app.MapGet("/admin/api/audit", async (HttpContext ctx, int? limit, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    return Results.Ok(new { items = await store.ListAuditEntriesAsync(sess.TenantId, limit ?? 200, ascending: false, ct) });
});

app.MapGet("/admin/api/audit/verify", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false);
    if (err is not null || sess is null) return err!;
    var all = await store.ListAuditEntriesAsync(sess.TenantId, 5000, ascending: true, ct);
    var (valid, badSeq, reason) = AuditChain.Verify(all);
    return Results.Ok(new { valid, checked_entries = all.Count, first_invalid_sequence = badSeq, reason });
});

// ---- Multi-Admin RBAC User Management (owner only) ----
app.MapGet("/admin/api/users", async (HttpContext ctx, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, false, minRole: AdminRoles.Owner);
    if (err is not null || sess is null) return err!;
    var list = await store.ListAdminUsersAsync(sess.TenantId, ct);
    return Results.Ok(new { items = list.Select(u => new { u.Id, u.Username, u.Role, u.CreatedAtUnix, is_self = u.Id == sess.UserId }) });
});

app.MapPost("/admin/api/users", async (HttpContext ctx, CreateAdminUserReq req, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: true, minRole: AdminRoles.Owner);
    if (err is not null || sess is null) return err!;
    if (string.IsNullOrWhiteSpace(req.Username) || req.Username.Trim().Length < 3 || string.IsNullOrEmpty(req.Password) || req.Password.Length < 8)
        return Results.Json(new { error = "username_min_3_and_password_min_8" }, statusCode: 400);
    if (!AdminRoles.IsValid(req.Role))
        return Results.Json(new { error = "invalid_role_use_owner_operator_auditor" }, statusCode: 400);

    var now = clock.GetUtcNow().ToUnixTimeSeconds();
    var created = await store.CreateAdminUserAsync(sess.TenantId, req.Username, PasswordHasher.Hash(req.Password), AdminRoles.Normalize(req.Role), now, ct);
    if (created is null) return Results.Json(new { error = "username_already_exists" }, statusCode: 409);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "admin_user.created", "admin_user", created.Id, JsonSerializer.Serialize(new { username = created.Username, role = created.Role }), now, ct);
    return Results.Json(new { created.Id, created.Username, created.Role, created.CreatedAtUnix }, statusCode: 201);
});

app.MapDelete("/admin/api/users/{id}", async (HttpContext ctx, string id, CancellationToken ct) =>
{
    var (sess, err) = await RequireAdminAsync(ctx, requireCsrf: true, requireStepUp: true, minRole: AdminRoles.Owner);
    if (err is not null || sess is null) return err!;
    if (ConstantTime.EqualsUtf8(id, sess.UserId))
        return Results.Json(new { error = "cannot_delete_current_admin" }, statusCode: 400);
    var ok = await store.DeleteAdminUserAsync(sess.TenantId, id, ct);
    if (!ok) return Results.Json(new { error = "admin_user_not_found" }, statusCode: 404);
    await store.AppendAuditAsync(sess.TenantId, "admin", sess.Username, "admin_user.deleted", "admin_user", id, "{}", clock.GetUtcNow().ToUnixTimeSeconds(), ct);
    return Results.Ok(new { deleted = true });
});

app.Run();

public partial class Program { }
