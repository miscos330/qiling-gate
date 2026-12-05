namespace QilingGate.Domain;

public enum LicenseStatus
{
    Active = 0,
    Suspended = 1,
    Revoked = 2,
    Expired = 3,
}

public enum DeviceStatus
{
    Active = 0,
    Unbound = 1,
    Banned = 2,
}

public enum SessionStatus
{
    Active = 0,
    Revoked = 1,
    Expired = 2,
}

public sealed record Tenant(
    string Id,
    string Slug,
    string Name,
    long CreatedAtUnix);

public sealed record Product(
    string Id,
    string TenantId,
    string Code,
    string Name,
    int DefaultMaxSeats,
    int DefaultLeaseTtlSeconds,
    int DefaultGraceSeconds,
    IReadOnlyList<string> AcceptedBuilds,
    bool RequireBuildAllowlist,
    long CreatedAtUnix,
    long UpdatedAtUnix);

public sealed record License(
    string Id,
    string TenantId,
    string ProductId,
    string KeyHashHex,
    string KeyPrefix,
    string Label,
    LicenseStatus Status,
    int MaxSeats,
    int LeaseTtlSeconds,
    int GraceSeconds,
    long SessionEpoch,
    long? ExpiresAtUnix,
    string MetadataJson,
    long CreatedAtUnix,
    long UpdatedAtUnix);

public sealed record Device(
    string Id,
    string TenantId,
    string LicenseId,
    string DeviceKeyId,
    string PublicKeyBase64Url,
    string FingerprintLabel,
    DeviceStatus Status,
    long FirstSeenAtUnix,
    long LastSeenAtUnix,
    long UpdatedAtUnix);

public sealed record LeaseSession(
    string Id,
    string TenantId,
    string ProductId,
    string LicenseId,
    string DeviceId,
    string DeviceKeyId,
    long SessionEpoch,
    SessionStatus Status,
    string RefreshTokenHashHex,
    string? PreviousRefreshTokenHashHex,
    long? PreviousRefreshGraceUntilUnix,
    string? CachedLeaseEnvelopeJson,
    long IssuedAtUnix,
    long NotBeforeUnix,
    long ExpiresAtUnix,
    int GraceSeconds,
    string ClientBuild,
    long UpdatedAtUnix);

public sealed record ChallengeRecord(
    string Id,
    string TenantId,
    string Purpose,
    string NonceBase64Url,
    string? ExpectedDeviceKeyId,
    long IssuedAtUnix,
    long ExpiresAtUnix,
    long? ConsumedAtUnix);

public sealed record SignedLeasePayload(
    int Version,
    string LeaseId,
    string TenantId,
    string ProductCode,
    string LicenseId,
    string DeviceKeyId,
    long SessionEpoch,
    long IssuedAtUnix,
    long NotBeforeUnix,
    long ExpiresAtUnix,
    int GraceSeconds,
    string ClientBuild,
    bool Offline);

public sealed record SignedEnvelope(
    string Algorithm,
    string KeyId,
    string PayloadBase64Url,
    string SignatureBase64Url);

public sealed record ArtifactGrantPayload(
    int Version,
    string TokenId,
    string ShardHint,
    string TenantId,
    string ProductCode,
    string LicenseId,
    string DeviceKeyId,
    long SessionEpoch,
    string ArtifactPath,
    string ArtifactSha256Hex,
    bool OneShot,
    long IssuedAtUnix,
    long NotBeforeUnix,
    long ExpiresAtUnix);

public sealed record ContentKeyEnvelope(
    string Algorithm,
    string EphemeralPublicKeySpkiBase64Url,
    string NonceBase64Url,
    string CiphertextBase64Url,
    string TagBase64Url,
    string AadBase64Url);

public sealed record SigningKeyRecord(
    string KeyId,
    string Algorithm,
    string PublicKeyBase64Url,
    bool IsPrimary,
    bool IsVerifyEnabled,
    long CreatedAtUnix,
    long? RetiredAtUnix);

public sealed record AdminUser(
    string Id,
    string TenantId,
    string Username,
    string PasswordHash,
    string Role,
    long CreatedAtUnix);

public sealed record AdminSession(
    string Id,
    string TenantId,
    string UserId,
    string Username,
    string Role,
    string TokenHashHex,
    string CsrfToken,
    long IssuedAtUnix,
    long ExpiresAtUnix,
    long StepUpExpiresAtUnix);

public sealed record WebhookEndpoint(
    string Id,
    string TenantId,
    string Name,
    string Url,
    string SigningSecret,
    IReadOnlyList<string> Events,
    bool Enabled,
    long CreatedAtUnix);

public sealed record WebhookDelivery(
    string Id,
    string TenantId,
    string WebhookId,
    string EventType,
    string PayloadJson,
    int HttpStatus,
    bool Succeeded,
    string? ErrorMessage,
    long AttemptedAtUnix);

public sealed record AuditEntry(
    long Sequence,
    string TenantId,
    string ActorKind,
    string ActorId,
    string Action,
    string TargetType,
    string TargetId,
    string DetailJson,
    long OccurredAtUnix,
    string PrevHashHex,
    string EntryHashHex);

public sealed record DashboardStats(
    int Products,
    int ActiveLicenses,
    int RevokedOrSuspendedLicenses,
    int ActiveDevices,
    int ActiveSessions,
    int EnabledWebhooks,
    long AuditEntries);
