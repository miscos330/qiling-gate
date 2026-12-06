using QilingGate.Domain;

namespace QilingGate.Storage;

public sealed record ChallengeConsumeResult(bool Ok, ChallengeRecord? Challenge, string? Error);

public sealed record ActivationPreparation(
    bool Ok,
    string? Error,
    Product? Product,
    License? License,
    string? ProposedLeaseId,
    long IssuedAtUnix,
    long NotBeforeUnix,
    long ExpiresAtUnix,
    int GraceSeconds);

public sealed record ActivationCommitResult(
    bool Ok,
    string? Error,
    Device? Device,
    LeaseSession? Session);

public enum RenewPrepOutcome
{
    ReadyToSign = 0,
    IdempotentReplay = 1,
    Rejected = 2,
    RefreshReplayRevoked = 3,
}

public sealed record RenewPreparation(
    RenewPrepOutcome Outcome,
    string? Error,
    Product? Product,
    License? License,
    Device? Device,
    LeaseSession? Session,
    string? CachedEnvelopeJson,
    long IssuedAtUnix,
    long NotBeforeUnix,
    long ExpiresAtUnix);

public sealed record RenewCommitResult(bool Ok, string? Error, LeaseSession? Session);

public sealed record LiveAuthorizationResult(
    bool Allowed,
    string? Error,
    Product? Product,
    License? License,
    Device? Device,
    LeaseSession? Session);

public interface IGateStore
{
    string ProviderName { get; }
    Task InitializeAsync(CancellationToken ct = default);

    // Tenants
    Task<Tenant> EnsureTenantAsync(string slug, string name, long nowUnix, CancellationToken ct = default);
    Task<Tenant?> GetTenantBySlugAsync(string slug, CancellationToken ct = default);
    Task<Tenant?> GetTenantByIdAsync(string tenantId, CancellationToken ct = default);

    // Products (single DB source of truth for accepted_builds)
    Task<Product> CreateProductAsync(Product product, CancellationToken ct = default);
    Task<Product?> UpdateProductAsync(string tenantId, string productId, string name, int defaultMaxSeats, int defaultLeaseTtlSeconds, int defaultGraceSeconds, IReadOnlyList<string> acceptedBuilds, bool requireBuildAllowlist, long nowUnix, CancellationToken ct = default);
    Task<Product?> GetProductByCodeAsync(string tenantId, string code, CancellationToken ct = default);
    Task<Product?> GetProductByIdAsync(string tenantId, string productId, CancellationToken ct = default);
    Task<IReadOnlyList<Product>> ListProductsAsync(string tenantId, CancellationToken ct = default);

    // Licenses
    Task<License> CreateLicenseAsync(License license, CancellationToken ct = default);
    Task<License?> GetLicenseByIdAsync(string tenantId, string licenseId, CancellationToken ct = default);
    Task<License?> GetLicenseByHashAsync(string tenantId, string keyHashHex, CancellationToken ct = default);
    Task<IReadOnlyList<License>> ListLicensesAsync(string tenantId, string? productId = null, int limit = 200, CancellationToken ct = default);
    Task<License?> SetLicenseStatusAsync(string tenantId, string licenseId, LicenseStatus status, bool bumpSessionEpoch, long nowUnix, CancellationToken ct = default);
    Task<int> RevokeAllSessionsForLicenseAsync(string tenantId, string licenseId, bool bumpSessionEpoch, long nowUnix, CancellationToken ct = default);

    // Devices (single-device unbind NEVER bumps license-wide session_epoch)
    Task<IReadOnlyList<Device>> ListDevicesAsync(string tenantId, string? licenseId = null, int limit = 200, CancellationToken ct = default);
    Task<Device?> SetDeviceStatusAsync(string tenantId, string deviceId, DeviceStatus status, long nowUnix, CancellationToken ct = default);

    // Challenges (tenant-checked BEFORE consumption; NTP-safe timestamps; TTL purge)
    Task<ChallengeRecord> CreateChallengeAsync(ChallengeRecord challenge, CancellationToken ct = default);
    Task<ChallengeConsumeResult> ConsumeChallengeAsync(string expectedTenantId, string expectedPurpose, string challengeId, long nowUnix, CancellationToken ct = default);
    Task<int> PurgeExpiredChallengesAsync(long nowUnix, CancellationToken ct = default);

    // Two-phase Activation & Renewal (signing strictly OUTSIDE DB locks!)
    Task<ActivationPreparation> PrepareActivateAsync(
        string tenantId,
        string keyHashHex,
        string productCode,
        string deviceKeyId,
        string clientBuild,
        long nowUnix,
        int notBeforeLeewaySeconds,
        CancellationToken ct = default);

    Task<ActivationCommitResult> CommitActivateAsync(
        string tenantId,
        string licenseId,
        string productId,
        string leaseId,
        string deviceKeyId,
        string devicePublicKeyBase64Url,
        string fingerprintLabel,
        string clientBuild,
        string refreshTokenHashHex,
        string signedEnvelopeJson,
        long expectedEpoch,
        long issuedAtUnix,
        long notBeforeUnix,
        long expiresAtUnix,
        int graceSeconds,
        long nowUnix,
        CancellationToken ct = default);

    Task<RenewPreparation> PrepareRenewAsync(
        string tenantId,
        string leaseId,
        string deviceKeyId,
        string presentedRefreshTokenHashHex,
        string clientBuild,
        long nowUnix,
        int notBeforeLeewaySeconds,
        bool strictEpochBumpOnReplay,
        CancellationToken ct = default);

    Task<RenewCommitResult> CommitRenewAsync(
        string tenantId,
        string leaseId,
        string expectedOldRefreshTokenHashHex,
        string newRefreshTokenHashHex,
        long prevRefreshGraceUntilUnix,
        string signedEnvelopeJson,
        long issuedAtUnix,
        long notBeforeUnix,
        long expiresAtUnix,
        string clientBuild,
        long nowUnix,
        CancellationToken ct = default);

    Task<bool> DeactivateSessionAsync(string tenantId, string leaseId, string deviceKeyId, long nowUnix, CancellationToken ct = default);

    // Live DB authorization check for EVERY lease-bound action (artifact grants, content key envelopes, offline checkout)
    Task<LiveAuthorizationResult> AuthorizeLiveLeaseAsync(
        string tenantId,
        string leaseId,
        string deviceKeyId,
        long leaseEpoch,
        long nowUnix,
        CancellationToken ct = default);

    Task<IReadOnlyList<LeaseSession>> ListSessionsAsync(string tenantId, string? licenseId = null, bool activeOnly = false, long nowUnix = 0, int limit = 200, CancellationToken ct = default);
    Task<int> SweepExpiredSessionsAsync(long nowUnix, CancellationToken ct = default);

    // Admin Users & Sessions (read-only lookup on invalid/expired cookies — ZERO DB writes!)
    Task<AdminUser?> GetAdminUserByUsernameAsync(string username, CancellationToken ct = default);
    Task<AdminUser> EnsureAdminUserAsync(string tenantId, string username, string passwordHash, string role, long nowUnix, CancellationToken ct = default);
    Task<AdminUser?> CreateAdminUserAsync(string tenantId, string username, string passwordHash, string role, long nowUnix, CancellationToken ct = default);
    Task<IReadOnlyList<AdminUser>> ListAdminUsersAsync(string tenantId, CancellationToken ct = default);
    Task<bool> DeleteAdminUserAsync(string tenantId, string userId, CancellationToken ct = default);
    Task<AdminSession> CreateAdminSessionAsync(AdminSession session, CancellationToken ct = default);
    Task<AdminSession?> GetAdminSessionByTokenHashAsync(string tokenHashHex, long nowUnix, CancellationToken ct = default);
    Task<bool> ExtendAdminStepUpAsync(string sessionId, long newStepUpExpiresAtUnix, CancellationToken ct = default);
    Task DeleteAdminSessionAsync(string sessionId, CancellationToken ct = default);

    // Webhooks
    Task<WebhookEndpoint> CreateWebhookAsync(WebhookEndpoint webhook, CancellationToken ct = default);
    Task<bool> DeleteWebhookAsync(string tenantId, string webhookId, CancellationToken ct = default);
    Task<IReadOnlyList<WebhookEndpoint>> ListWebhooksAsync(string tenantId, CancellationToken ct = default);
    Task RecordWebhookDeliveryAsync(WebhookDelivery delivery, CancellationToken ct = default);
    Task<IReadOnlyList<WebhookDelivery>> ListWebhookDeliveriesAsync(string tenantId, int limit = 100, CancellationToken ct = default);

    // Tamper-evident Audit Chain
    Task<AuditEntry> AppendAuditAsync(
        string tenantId,
        string actorKind,
        string actorId,
        string action,
        string targetType,
        string targetId,
        string? detailJson,
        long occurredAtUnix,
        CancellationToken ct = default);
    Task<IReadOnlyList<AuditEntry>> ListAuditEntriesAsync(string tenantId, int limit = 500, bool ascending = false, CancellationToken ct = default);
    Task<DashboardStats> GetDashboardStatsAsync(string tenantId, long nowUnix, CancellationToken ct = default);
}

internal static class MigrationLoader
{
    public static string Load(string provider, string fileName)
    {
        var asm = typeof(MigrationLoader).Assembly;
        var suffix = $".Migrations.{provider}.{fileName}";
        var resName = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"Embedded migration resource not found: {suffix}");
        using var stream = asm.GetManifestResourceStream(resName)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
