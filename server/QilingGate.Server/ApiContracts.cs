using QilingGate.Domain;
using QilingGate.Storage;

namespace QilingGate.Server;

public sealed class BackgroundSweeperService : BackgroundService
{
    private readonly IGateStore _store;
    private readonly TimeProvider _clock;

    public BackgroundSweeperService(IGateStore store, TimeProvider clock)
    {
        _store = store;
        _clock = clock;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken);
                var now = _clock.GetUtcNow().ToUnixTimeSeconds();
                await _store.SweepExpiredSessionsAsync(now, stoppingToken);
                await _store.PurgeExpiredChallengesAsync(now, stoppingToken);
            }
            catch (OperationCanceledException) { break; }
            catch { /* transient sweep errors retry next tick */ }
        }
    }
}

public sealed record ChallengeReq(string? Tenant, string Purpose, string? DeviceKeyId);
public sealed record ActivateReq(string? Tenant, string ProductCode, string LicenseKey, string? ClientBuild, string? FingerprintLabel, string ChallengeId, string Nonce, string DevicePublicKey, long TimestampUnix, string Signature);
public sealed record RenewReq(string? Tenant, string LeaseId, string RefreshToken, string? ClientBuild, string ChallengeId, string Nonce, string DevicePublicKey, long TimestampUnix, string Signature);
public sealed record DeactivateReq(string? Tenant, string LeaseId, string ChallengeId, string Nonce, string DevicePublicKey, long TimestampUnix, string Signature);
public sealed record VerifyOfflineReq(SignedEnvelope Envelope);
public sealed record ArtifactGrantReq(string? Tenant, SignedEnvelope LeaseEnvelope, string ArtifactPath, string ArtifactSha256Hex, bool OneShot, int TtlSeconds, string ChallengeId, string Nonce, string DevicePublicKey, long TimestampUnix, string Signature);
public sealed record ContentKeyReq(string? Tenant, SignedEnvelope LeaseEnvelope, string RecipientEcdhPublicKeySpki, string ContentKeyBase64Url, string ChallengeId, string Nonce, string DevicePublicKey, long TimestampUnix, string Signature);
public sealed record OfflineCheckoutReq(string? Tenant, SignedEnvelope LeaseEnvelope, int DurationSeconds, string ChallengeId, string Nonce, string DevicePublicKey, long TimestampUnix, string Signature);
public sealed record ProvisionHookReq(string? Tenant, string Action, string? ProductCode, string? LicenseId, string? Label, int? MaxSeats, int DurationDays, string? ExternalOrderId);
public sealed record LoginReq(string? Username, string? Password);
public sealed record StepUpReq(string? Password);
public sealed record CreateProductReq(string Code, string Name, int DefaultMaxSeats, int DefaultLeaseTtlSeconds, int DefaultGraceSeconds, IReadOnlyList<string>? AcceptedBuilds, bool RequireBuildAllowlist);
public sealed record UpdateProductReq(string Name, int DefaultMaxSeats, int DefaultLeaseTtlSeconds, int DefaultGraceSeconds, IReadOnlyList<string>? AcceptedBuilds, bool RequireBuildAllowlist);
public sealed record CreateLicensesReq(string? ProductId, int Count, string? Label, string? KeyPrefixTag, int? MaxSeats, int? LeaseTtlSeconds, int? GraceSeconds, int? DurationDays);
public sealed record SetLicenseStatusReq(string Status);
public sealed record CreateWebhookReq(string Name, string Url, IReadOnlyList<string>? Events);
public sealed record CreateAdminUserReq(string Username, string Password, string Role);

public static class OpenApiDocumentBuilder
{
    public static readonly string Json = """
    {
      "openapi": "3.1.0",
      "info": {
        "title": "QilingGate API",
        "version": "0.2.1",
        "license": { "name": "Apache-2.0" },
        "description": "Self-hosted open-source software licensing and Ed25519 release verification server."
      },
      "paths": {
        "/healthz": { "get": { "summary": "Service health and active key ID" } },
        "/metrics": { "get": { "summary": "Prometheus v0.0.4 runtime metrics (optional bearer guard)" } },
        "/docs": { "get": { "summary": "Interactive built-in OpenAPI documentation page" } },
        "/v2/jwks": { "get": { "summary": "Public Ed25519 verification keys" } },
        "/v2/challenges": { "post": { "summary": "Issue single-use PoP challenge with server_unix clock anchor" } },
        "/v2/leases/activate": { "post": { "summary": "Activate license seat with Ed25519 device PoP" } },
        "/v2/leases/renew": { "post": { "summary": "Atomic two-phase lease renewal with idempotent replay grace" } },
        "/v2/leases/deactivate": { "post": { "summary": "Release active license seat" } },
        "/v2/leases/verify-offline": { "post": { "summary": "Stateless Ed25519 offline lease verification" } },
        "/v2/actions/artifact-grants": { "post": { "summary": "Mint live-DB-verified artifact download grant" } },
        "/v2/actions/content-keys": { "post": { "summary": "Wrap content key via ECDH-P256 + HKDF-SHA256 + AES-256-GCM" } },
        "/v2/actions/offline-checkout": { "post": { "summary": "Check out signed offline Ed25519 license file" } },
        "/v2/hooks/provision": { "post": { "summary": "HMAC-SHA256 signed inbound commerce provisioning webhook" } },
        "/v2/hooks/stripe": { "post": { "summary": "Native Stripe webhook adapter (Stripe-Signature t/v1 constant-time check)" } },
        "/admin/api/auth/login": { "post": { "summary": "Sign in to admin console (HttpOnly cookie + memory CSRF)" } },
        "/admin/api/auth/step-up": { "post": { "summary": "Re-authenticate for bounded step-up actions (1-30 min)" } },
        "/admin/api/dashboard": { "get": { "summary": "Tenant KPI summary (auditor+)" } },
        "/admin/api/products": { "get": { "summary": "List products (auditor+)" }, "post": { "summary": "Create product (operator+)" } },
        "/admin/api/products/{id}": { "put": { "summary": "Update product allowlist/TTL/grace (operator+)" } },
        "/admin/api/licenses": { "get": { "summary": "List licenses (auditor+)" }, "post": { "summary": "Batch create licenses (operator+)" } },
        "/admin/api/devices": { "get": { "summary": "List bound devices (auditor+)" } },
        "/admin/api/keys/rotate": { "post": { "summary": "Rotate Ed25519 signing key (owner + step-up)" } },
        "/admin/api/webhooks": { "get": { "summary": "List outbound webhooks (auditor+)" }, "post": { "summary": "Create webhook (owner + step-up)" } },
        "/admin/api/webhooks/deliveries": { "get": { "summary": "List webhook delivery logs (auditor+)" } },
        "/admin/api/users": { "get": { "summary": "List admin users (owner)" }, "post": { "summary": "Create admin user (owner + step-up)" } },
        "/admin/api/users/{id}": { "delete": { "summary": "Delete admin user (owner + step-up)" } },
        "/admin/api/audit/verify": { "get": { "summary": "Verify tamper-evident SHA-256 audit hash chain (auditor+)" } }
      }
    }
    """;
}
