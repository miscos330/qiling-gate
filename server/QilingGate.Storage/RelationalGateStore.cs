using System.Data;
using System.Data.Common;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Npgsql;
using QilingGate.Domain;

namespace QilingGate.Storage;

/// <summary>
/// Bounded exponential-backoff retry helper for PostgreSQL SERIALIZABLE (40001) and deadlock (40P01).
/// </summary>
public static class SerializableRetry
{
    public const string SerializationFailureSqlState = "40001";
    public const string DeadlockDetectedSqlState = "40P01";

    public static bool IsRetryableSqlState(string? sqlState) =>
        sqlState is SerializationFailureSqlState or DeadlockDetectedSqlState;

    public static async Task<T> ExecuteAsync<T>(
        Func<int, CancellationToken, Task<T>> operation,
        Func<Exception, bool> isRetryable,
        int maxAttempts = 5,
        int baseDelayMs = 15,
        CancellationToken ct = default)
    {
        if (maxAttempts < 1) throw new ArgumentOutOfRangeException(nameof(maxAttempts));

        for (var attempt = 1; ; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                return await operation(attempt, ct);
            }
            catch (Exception ex) when (attempt < maxAttempts && isRetryable(ex))
            {
                var delayMs = baseDelayMs * (1 << Math.Min(attempt - 1, 5)) + Random.Shared.Next(0, Math.Max(1, baseDelayMs));
                await Task.Delay(delayMs, ct);
            }
        }
    }
}

public abstract class RelationalGateStore : IGateStore
{
    public abstract string ProviderName { get; }
    protected abstract string MigrationFolder { get; }
    protected virtual string LicenseRowLockClause => string.Empty;
    protected virtual object BoolParam(bool value) => value ? 1 : 0;

    protected abstract Task<DbConnection> OpenConnectionAsync(CancellationToken ct);
    protected abstract Task<T> RunReadAsync<T>(Func<DbConnection, CancellationToken, Task<T>> work, CancellationToken ct);
    protected abstract Task<T> RunWriteTxAsync<T>(Func<DbConnection, DbTransaction, CancellationToken, Task<T>> work, CancellationToken ct);
    protected virtual Task<T> RunAuditWriteTxAsync<T>(string tenantId, Func<DbConnection, DbTransaction, CancellationToken, Task<T>> work, CancellationToken ct) =>
        RunWriteTxAsync(work, ct);

    public virtual async Task InitializeAsync(CancellationToken ct = default)
    {
        var sql = MigrationLoader.Load(MigrationFolder, "001_initial.sql");
        await RunWriteTxAsync(async (conn, tx, token) =>
        {
            await ExecNonQueryAsync(conn, tx, sql, null, token);
            await ExecNonQueryAsync(
                conn, tx,
                "INSERT INTO schema_migrations (version, applied_at_unix) VALUES (@v, @t) ON CONFLICT(version) DO NOTHING",
                new Dictionary<string, object?> { ["@v"] = "001_initial", ["@t"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() },
                token);
            return 0;
        }, ct);
    }

    public Task<Tenant> EnsureTenantAsync(string slug, string name, long nowUnix, CancellationToken ct = default)
    {
        var cleanSlug = slug.Trim().ToLowerInvariant();
        return RunWriteTxAsync(async (conn, tx, token) =>
        {
            var existing = await QuerySingleAsync(
                conn, tx,
                "SELECT id, slug, name, created_at_unix FROM tenants WHERE slug = @slug",
                new Dictionary<string, object?> { ["@slug"] = cleanSlug },
                ReadTenant, token);
            if (existing is not null) return existing;

            var tenant = new Tenant(NewId("ten"), cleanSlug, name.Trim(), nowUnix);
            await ExecNonQueryAsync(
                conn, tx,
                "INSERT INTO tenants (id, slug, name, created_at_unix) VALUES (@id, @slug, @name, @ts) ON CONFLICT(slug) DO NOTHING",
                new Dictionary<string, object?> { ["@id"] = tenant.Id, ["@slug"] = tenant.Slug, ["@name"] = tenant.Name, ["@ts"] = tenant.CreatedAtUnix },
                token);
            return (await QuerySingleAsync(
                conn, tx,
                "SELECT id, slug, name, created_at_unix FROM tenants WHERE slug = @slug",
                new Dictionary<string, object?> { ["@slug"] = cleanSlug },
                ReadTenant, token))!;
        }, ct);
    }

    public Task<Tenant?> GetTenantBySlugAsync(string slug, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(
            conn, null,
            "SELECT id, slug, name, created_at_unix FROM tenants WHERE slug = @slug",
            new Dictionary<string, object?> { ["@slug"] = slug.Trim().ToLowerInvariant() },
            ReadTenant, token), ct);

    public Task<Tenant?> GetTenantByIdAsync(string tenantId, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(
            conn, null,
            "SELECT id, slug, name, created_at_unix FROM tenants WHERE id = @id",
            new Dictionary<string, object?> { ["@id"] = tenantId },
            ReadTenant, token), ct);

    public Task<Product> CreateProductAsync(Product product, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var buildsJson = JsonSerializer.Serialize(NormalizeBuilds(product.AcceptedBuilds));
            var normalized = product with { Code = product.Code.Trim().ToLowerInvariant(), AcceptedBuilds = NormalizeBuilds(product.AcceptedBuilds) };
            await ExecNonQueryAsync(conn, tx,
                @"INSERT INTO products (id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix)
                  VALUES (@id, @tid, @code, @name, @seats, @ttl, @grace, @builds, @req, @c, @u)",
                new Dictionary<string, object?>
                {
                    ["@id"] = normalized.Id,
                    ["@tid"] = normalized.TenantId,
                    ["@code"] = normalized.Code,
                    ["@name"] = normalized.Name.Trim(),
                    ["@seats"] = Math.Max(1, normalized.DefaultMaxSeats),
                    ["@ttl"] = Math.Max(30, normalized.DefaultLeaseTtlSeconds),
                    ["@grace"] = Math.Max(0, normalized.DefaultGraceSeconds),
                    ["@builds"] = buildsJson,
                    ["@req"] = BoolParam(normalized.RequireBuildAllowlist),
                    ["@c"] = normalized.CreatedAtUnix,
                    ["@u"] = normalized.UpdatedAtUnix,
                }, token);
            return normalized;
        }, ct);

    public Task<Product?> UpdateProductAsync(
        string tenantId, string productId, string name, int defaultMaxSeats,
        int defaultLeaseTtlSeconds, int defaultGraceSeconds,
        IReadOnlyList<string> acceptedBuilds, bool requireBuildAllowlist, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var builds = NormalizeBuilds(acceptedBuilds);
            var changed = await ExecNonQueryAsync(conn, tx,
                @"UPDATE products
                  SET name = @name, default_max_seats = @seats, default_lease_ttl_seconds = @ttl,
                      default_grace_seconds = @grace, accepted_builds_json = @builds,
                      require_build_allowlist = @req, updated_at_unix = @u
                  WHERE id = @id AND tenant_id = @tid",
                new Dictionary<string, object?>
                {
                    ["@id"] = productId,
                    ["@tid"] = tenantId,
                    ["@name"] = name.Trim(),
                    ["@seats"] = Math.Max(1, defaultMaxSeats),
                    ["@ttl"] = Math.Max(30, defaultLeaseTtlSeconds),
                    ["@grace"] = Math.Max(0, defaultGraceSeconds),
                    ["@builds"] = JsonSerializer.Serialize(builds),
                    ["@req"] = BoolParam(requireBuildAllowlist),
                    ["@u"] = nowUnix,
                }, token);
            if (changed == 0) return null;
            return await QuerySingleAsync(conn, tx,
                "SELECT id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix FROM products WHERE id = @id AND tenant_id = @tid",
                new Dictionary<string, object?> { ["@id"] = productId, ["@tid"] = tenantId },
                ReadProduct, token);
        }, ct);

    public Task<Product?> GetProductByCodeAsync(string tenantId, string code, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(conn, null,
            "SELECT id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix FROM products WHERE tenant_id = @tid AND code = @code",
            new Dictionary<string, object?> { ["@tid"] = tenantId, ["@code"] = code.Trim().ToLowerInvariant() },
            ReadProduct, token), ct);

    public Task<Product?> GetProductByIdAsync(string tenantId, string productId, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(conn, null,
            "SELECT id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix FROM products WHERE tenant_id = @tid AND id = @id",
            new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = productId },
            ReadProduct, token), ct);

    public Task<IReadOnlyList<Product>> ListProductsAsync(string tenantId, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QueryListAsync(conn, null,
            "SELECT id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix FROM products WHERE tenant_id = @tid ORDER BY created_at_unix DESC",
            new Dictionary<string, object?> { ["@tid"] = tenantId },
            ReadProduct, token), ct);

    public Task<License> CreateLicenseAsync(License license, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            await ExecNonQueryAsync(conn, tx,
                @"INSERT INTO licenses (id, tenant_id, product_id, key_hash_hex, key_prefix, label, status, max_seats, lease_ttl_seconds, grace_seconds, session_epoch, expires_at_unix, metadata_json, created_at_unix, updated_at_unix)
                  VALUES (@id, @tid, @pid, @kh, @kp, @lbl, @st, @seats, @ttl, @grace, @epoch, @exp, @meta, @c, @u)",
                new Dictionary<string, object?>
                {
                    ["@id"] = license.Id,
                    ["@tid"] = license.TenantId,
                    ["@pid"] = license.ProductId,
                    ["@kh"] = license.KeyHashHex.ToLowerInvariant(),
                    ["@kp"] = license.KeyPrefix,
                    ["@lbl"] = license.Label,
                    ["@st"] = (int)license.Status,
                    ["@seats"] = Math.Max(1, license.MaxSeats),
                    ["@ttl"] = Math.Max(30, license.LeaseTtlSeconds),
                    ["@grace"] = Math.Max(0, license.GraceSeconds),
                    ["@epoch"] = license.SessionEpoch,
                    ["@exp"] = license.ExpiresAtUnix,
                    ["@meta"] = string.IsNullOrWhiteSpace(license.MetadataJson) ? "{}" : license.MetadataJson,
                    ["@c"] = license.CreatedAtUnix,
                    ["@u"] = license.UpdatedAtUnix,
                }, token);
            return license;
        }, ct);

    public Task<License?> GetLicenseByIdAsync(string tenantId, string licenseId, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(conn, null,
            SelectLicenseSql + " WHERE tenant_id = @tid AND id = @id",
            new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = licenseId },
            ReadLicense, token), ct);

    public Task<License?> GetLicenseByHashAsync(string tenantId, string keyHashHex, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(conn, null,
            SelectLicenseSql + " WHERE tenant_id = @tid AND key_hash_hex = @kh",
            new Dictionary<string, object?> { ["@tid"] = tenantId, ["@kh"] = keyHashHex.ToLowerInvariant() },
            ReadLicense, token), ct);

    public Task<IReadOnlyList<License>> ListLicensesAsync(string tenantId, string? productId = null, int limit = 200, CancellationToken ct = default) =>
        RunReadAsync((conn, token) =>
        {
            var capped = Math.Clamp(limit, 1, 1000);
            if (string.IsNullOrWhiteSpace(productId))
            {
                return QueryListAsync(conn, null,
                    SelectLicenseSql + " WHERE tenant_id = @tid ORDER BY created_at_unix DESC LIMIT @lim",
                    new Dictionary<string, object?> { ["@tid"] = tenantId, ["@lim"] = capped },
                    ReadLicense, token);
            }
            return QueryListAsync(conn, null,
                SelectLicenseSql + " WHERE tenant_id = @tid AND product_id = @pid ORDER BY created_at_unix DESC LIMIT @lim",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@pid"] = productId, ["@lim"] = capped },
                ReadLicense, token);
        }, ct);

    public Task<License?> SetLicenseStatusAsync(string tenantId, string licenseId, LicenseStatus status, bool bumpSessionEpoch, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var lic = await QuerySingleAsync(conn, tx,
                SelectLicenseSql + " WHERE tenant_id = @tid AND id = @id" + LicenseRowLockClause,
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = licenseId },
                ReadLicense, token);
            if (lic is null) return null;

            var newEpoch = bumpSessionEpoch ? lic.SessionEpoch + 1 : lic.SessionEpoch;
            await ExecNonQueryAsync(conn, tx,
                "UPDATE licenses SET status = @st, session_epoch = @ep, updated_at_unix = @u WHERE id = @id AND tenant_id = @tid",
                new Dictionary<string, object?> { ["@st"] = (int)status, ["@ep"] = newEpoch, ["@u"] = nowUnix, ["@id"] = licenseId, ["@tid"] = tenantId },
                token);

            if (status is LicenseStatus.Revoked or LicenseStatus.Suspended)
            {
                await ExecNonQueryAsync(conn, tx,
                    "UPDATE lease_sessions SET status = @rev, updated_at_unix = @u WHERE tenant_id = @tid AND license_id = @lid AND status = 0",
                    new Dictionary<string, object?> { ["@rev"] = (int)SessionStatus.Revoked, ["@u"] = nowUnix, ["@tid"] = tenantId, ["@lid"] = licenseId },
                    token);
            }

            return lic with { Status = status, SessionEpoch = newEpoch, UpdatedAtUnix = nowUnix };
        }, ct);

    public Task<int> RevokeAllSessionsForLicenseAsync(string tenantId, string licenseId, bool bumpSessionEpoch, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            if (bumpSessionEpoch)
            {
                await ExecNonQueryAsync(conn, tx,
                    "UPDATE licenses SET session_epoch = session_epoch + 1, updated_at_unix = @u WHERE tenant_id = @tid AND id = @lid",
                    new Dictionary<string, object?> { ["@u"] = nowUnix, ["@tid"] = tenantId, ["@lid"] = licenseId },
                    token);
            }
            return await ExecNonQueryAsync(conn, tx,
                "UPDATE lease_sessions SET status = @rev, updated_at_unix = @u WHERE tenant_id = @tid AND license_id = @lid AND status = 0",
                new Dictionary<string, object?> { ["@rev"] = (int)SessionStatus.Revoked, ["@u"] = nowUnix, ["@tid"] = tenantId, ["@lid"] = licenseId },
                token);
        }, ct);

    public Task<IReadOnlyList<Device>> ListDevicesAsync(string tenantId, string? licenseId = null, int limit = 200, CancellationToken ct = default) =>
        RunReadAsync((conn, token) =>
        {
            var capped = Math.Clamp(limit, 1, 1000);
            if (string.IsNullOrWhiteSpace(licenseId))
            {
                return QueryListAsync(conn, null,
                    SelectDeviceSql + " WHERE tenant_id = @tid ORDER BY last_seen_at_unix DESC LIMIT @lim",
                    new Dictionary<string, object?> { ["@tid"] = tenantId, ["@lim"] = capped },
                    ReadDevice, token);
            }
            return QueryListAsync(conn, null,
                SelectDeviceSql + " WHERE tenant_id = @tid AND license_id = @lid ORDER BY last_seen_at_unix DESC LIMIT @lim",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@lid"] = licenseId, ["@lim"] = capped },
                ReadDevice, token);
        }, ct);

    /// <summary>
    /// Unbinding or banning a single device revokes ONLY that device's sessions.
    /// Deliberately does NOT increment license.session_epoch so sibling devices stay online.
    /// </summary>
    public Task<Device?> SetDeviceStatusAsync(string tenantId, string deviceId, DeviceStatus status, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var dev = await QuerySingleAsync(conn, tx,
                SelectDeviceSql + " WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = deviceId },
                ReadDevice, token);
            if (dev is null) return null;

            await ExecNonQueryAsync(conn, tx,
                "UPDATE devices SET status = @st, updated_at_unix = @u WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@st"] = (int)status, ["@u"] = nowUnix, ["@tid"] = tenantId, ["@id"] = deviceId },
                token);

            if (status is DeviceStatus.Unbound or DeviceStatus.Banned)
            {
                await ExecNonQueryAsync(conn, tx,
                    "UPDATE lease_sessions SET status = @rev, updated_at_unix = @u WHERE tenant_id = @tid AND device_id = @did AND status = 0",
                    new Dictionary<string, object?> { ["@rev"] = (int)SessionStatus.Revoked, ["@u"] = nowUnix, ["@tid"] = tenantId, ["@did"] = deviceId },
                    token);
            }

            return dev with { Status = status, UpdatedAtUnix = nowUnix };
        }, ct);

    public Task<ChallengeRecord> CreateChallengeAsync(ChallengeRecord challenge, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            await ExecNonQueryAsync(conn, tx,
                @"INSERT INTO challenges (id, tenant_id, purpose, nonce_b64u, expected_device_key_id, issued_at_unix, expires_at_unix, consumed_at_unix)
                  VALUES (@id, @tid, @pur, @nonce, @dk, @iss, @exp, NULL)",
                new Dictionary<string, object?>
                {
                    ["@id"] = challenge.Id,
                    ["@tid"] = challenge.TenantId,
                    ["@pur"] = challenge.Purpose,
                    ["@nonce"] = challenge.NonceBase64Url,
                    ["@dk"] = challenge.ExpectedDeviceKeyId,
                    ["@iss"] = challenge.IssuedAtUnix,
                    ["@exp"] = challenge.ExpiresAtUnix,
                }, token);
            return challenge;
        }, ct);

    /// <summary>
    /// Verifies tenant &amp; purpose BEFORE setting consumed_at_unix (prevents cross-tenant challenge burning).
    /// </summary>
    public Task<ChallengeConsumeResult> ConsumeChallengeAsync(
        string expectedTenantId, string expectedPurpose, string challengeId, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var ch = await QuerySingleAsync(conn, tx,
                "SELECT id, tenant_id, purpose, nonce_b64u, expected_device_key_id, issued_at_unix, expires_at_unix, consumed_at_unix FROM challenges WHERE id = @id" + LicenseRowLockClause,
                new Dictionary<string, object?> { ["@id"] = challengeId },
                ReadChallenge, token);
            if (ch is null)
                return new ChallengeConsumeResult(false, null, "challenge_not_found");
            if (!ConstantTime.EqualsUtf8(ch.TenantId, expectedTenantId))
                return new ChallengeConsumeResult(false, null, "challenge_tenant_mismatch");
            if (!ConstantTime.EqualsUtf8(ch.Purpose, expectedPurpose))
                return new ChallengeConsumeResult(false, null, "challenge_purpose_mismatch");
            if (ch.ConsumedAtUnix.HasValue)
                return new ChallengeConsumeResult(false, null, "challenge_already_consumed");
            if (TimePolicy.IsExpired(ch.ExpiresAtUnix, nowUnix))
                return new ChallengeConsumeResult(false, null, "challenge_expired");

            var updated = await ExecNonQueryAsync(conn, tx,
                "UPDATE challenges SET consumed_at_unix = @now WHERE id = @id AND tenant_id = @tid AND consumed_at_unix IS NULL",
                new Dictionary<string, object?> { ["@now"] = nowUnix, ["@id"] = challengeId, ["@tid"] = expectedTenantId },
                token);
            if (updated != 1)
                return new ChallengeConsumeResult(false, null, "challenge_already_consumed");

            return new ChallengeConsumeResult(true, ch with { ConsumedAtUnix = nowUnix }, null);
        }, ct);

    public Task<int> PurgeExpiredChallengesAsync(long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync((conn, tx, token) => ExecNonQueryAsync(conn, tx,
            "DELETE FROM challenges WHERE expires_at_unix <= @now OR (consumed_at_unix IS NOT NULL AND consumed_at_unix <= @cutoff)",
            new Dictionary<string, object?> { ["@now"] = nowUnix, ["@cutoff"] = nowUnix - 300 },
            token), ct);

    public Task<ActivationPreparation> PrepareActivateAsync(
        string tenantId, string keyHashHex, string productCode, string deviceKeyId,
        string clientBuild, long nowUnix, int notBeforeLeewaySeconds, CancellationToken ct = default) =>
        RunReadAsync(async (conn, token) =>
        {
            var prod = await QuerySingleAsync(conn, null,
                "SELECT id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix FROM products WHERE tenant_id = @tid AND code = @code",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@code"] = productCode.Trim().ToLowerInvariant() },
                ReadProduct, token);
            if (prod is null)
                return new ActivationPreparation(false, "product_not_found", null, null, null, 0, 0, 0, 0);

            if (!IsBuildAllowed(prod, clientBuild))
                return new ActivationPreparation(false, "client_build_not_accepted", prod, null, null, 0, 0, 0, 0);

            var lic = await QuerySingleAsync(conn, null,
                SelectLicenseSql + " WHERE tenant_id = @tid AND key_hash_hex = @kh",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@kh"] = keyHashHex.ToLowerInvariant() },
                ReadLicense, token);
            if (lic is null || lic.ProductId != prod.Id)
                return new ActivationPreparation(false, "invalid_license_key", prod, null, null, 0, 0, 0, 0);

            var statusErr = ValidateLicenseUsable(lic, nowUnix);
            if (statusErr is not null)
                return new ActivationPreparation(false, statusErr, prod, lic, null, 0, 0, 0, 0);

            var existingDev = await QuerySingleAsync(conn, null,
                SelectDeviceSql + " WHERE license_id = @lid AND device_key_id = @dk",
                new Dictionary<string, object?> { ["@lid"] = lic.Id, ["@dk"] = deviceKeyId },
                ReadDevice, token);
            if (existingDev is { Status: DeviceStatus.Banned })
                return new ActivationPreparation(false, "device_banned", prod, lic, null, 0, 0, 0, 0);

            var ttl = lic.LeaseTtlSeconds > 0 ? lic.LeaseTtlSeconds : prod.DefaultLeaseTtlSeconds;
            var grace = lic.GraceSeconds >= 0 ? lic.GraceSeconds : prod.DefaultGraceSeconds;
            var maxExp = lic.ExpiresAtUnix.HasValue ? Math.Min(nowUnix + ttl, lic.ExpiresAtUnix.Value) : nowUnix + ttl;
            if (TimePolicy.IsExpired(maxExp, nowUnix))
                return new ActivationPreparation(false, "license_expired", prod, lic, null, 0, 0, 0, 0);

            return new ActivationPreparation(
                true,
                null,
                prod,
                lic,
                NewId("lse"),
                nowUnix,
                TimePolicy.IssueNotBefore(nowUnix, notBeforeLeewaySeconds),
                maxExp,
                grace);
        }, ct);

    /// <summary>
    /// Locks ONLY the target license row (never products!). Counts strictly unexpired active seats (expires_at_unix > now).
    /// </summary>
    public Task<ActivationCommitResult> CommitActivateAsync(
        string tenantId, string licenseId, string productId, string leaseId,
        string deviceKeyId, string devicePublicKeyBase64Url, string fingerprintLabel,
        string clientBuild, string refreshTokenHashHex, string signedEnvelopeJson,
        long expectedEpoch, long issuedAtUnix, long notBeforeUnix, long expiresAtUnix,
        int graceSeconds, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            // Lock ONLY the single license row — never `FOR UPDATE` on products!
            var lic = await QuerySingleAsync(conn, tx,
                SelectLicenseSql + " WHERE tenant_id = @tid AND id = @id" + LicenseRowLockClause,
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = licenseId },
                ReadLicense, token);
            if (lic is null)
                return new ActivationCommitResult(false, "license_not_found", null, null);

            var err = ValidateLicenseUsable(lic, nowUnix);
            if (err is not null)
                return new ActivationCommitResult(false, err, null, null);
            if (lic.SessionEpoch != expectedEpoch)
                return new ActivationCommitResult(false, "session_epoch_changed_retry", null, null);

            var dev = await QuerySingleAsync(conn, tx,
                SelectDeviceSql + " WHERE license_id = @lid AND device_key_id = @dk",
                new Dictionary<string, object?> { ["@lid"] = licenseId, ["@dk"] = deviceKeyId },
                ReadDevice, token);

            if (dev is { Status: DeviceStatus.Banned })
                return new ActivationCommitResult(false, "device_banned", null, null);

            if (dev is null)
            {
                dev = new Device(NewId("dev"), tenantId, licenseId, deviceKeyId, devicePublicKeyBase64Url, fingerprintLabel, DeviceStatus.Active, nowUnix, nowUnix, nowUnix);
                await ExecNonQueryAsync(conn, tx,
                    @"INSERT INTO devices (id, tenant_id, license_id, device_key_id, public_key_b64u, fingerprint_label, status, first_seen_at_unix, last_seen_at_unix, updated_at_unix)
                      VALUES (@id, @tid, @lid, @dk, @pub, @fp, 0, @fs, @ls, @u)",
                    new Dictionary<string, object?>
                    {
                        ["@id"] = dev.Id, ["@tid"] = tenantId, ["@lid"] = licenseId,
                        ["@dk"] = deviceKeyId, ["@pub"] = devicePublicKeyBase64Url,
                        ["@fp"] = fingerprintLabel, ["@fs"] = nowUnix, ["@ls"] = nowUnix, ["@u"] = nowUnix,
                    }, token);
            }
            else
            {
                dev = dev with { Status = DeviceStatus.Active, PublicKeyBase64Url = devicePublicKeyBase64Url, FingerprintLabel = fingerprintLabel, LastSeenAtUnix = nowUnix, UpdatedAtUnix = nowUnix };
                await ExecNonQueryAsync(conn, tx,
                    "UPDATE devices SET status = 0, public_key_b64u = @pub, fingerprint_label = @fp, last_seen_at_unix = @ls, updated_at_unix = @u WHERE id = @id",
                    new Dictionary<string, object?> { ["@pub"] = devicePublicKeyBase64Url, ["@fp"] = fingerprintLabel, ["@ls"] = nowUnix, ["@u"] = nowUnix, ["@id"] = dev.Id },
                    token);
            }

            // Re-activate seamlessly on the SAME device by retiring its previous active sessions
            await ExecNonQueryAsync(conn, tx,
                "UPDATE lease_sessions SET status = @exp, updated_at_unix = @u WHERE license_id = @lid AND device_key_id = @dk AND status = 0",
                new Dictionary<string, object?> { ["@exp"] = (int)SessionStatus.Expired, ["@u"] = nowUnix, ["@lid"] = licenseId, ["@dk"] = deviceKeyId },
                token);

            // Lazily expire dead sessions from crashed clients so seats never leak!
            await ExecNonQueryAsync(conn, tx,
                "UPDATE lease_sessions SET status = @exp, updated_at_unix = @u WHERE license_id = @lid AND status = 0 AND expires_at_unix <= @now",
                new Dictionary<string, object?> { ["@exp"] = (int)SessionStatus.Expired, ["@u"] = nowUnix, ["@lid"] = licenseId, ["@now"] = nowUnix },
                token);

            // Count ONLY strictly unexpired active sessions held by other devices
            var activeSeats = await ExecScalarLongAsync(conn, tx,
                "SELECT COUNT(*) FROM lease_sessions WHERE license_id = @lid AND status = 0 AND expires_at_unix > @now",
                new Dictionary<string, object?> { ["@lid"] = licenseId, ["@now"] = nowUnix },
                token);

            if (activeSeats >= lic.MaxSeats)
                return new ActivationCommitResult(false, "seat_limit_exceeded", null, null);

            var session = new LeaseSession(
                leaseId, tenantId, productId, licenseId, dev.Id, deviceKeyId,
                lic.SessionEpoch, SessionStatus.Active, refreshTokenHashHex.ToLowerInvariant(),
                null, null, signedEnvelopeJson, issuedAtUnix, notBeforeUnix, expiresAtUnix,
                graceSeconds, clientBuild, nowUnix);

            await ExecNonQueryAsync(conn, tx,
                @"INSERT INTO lease_sessions (id, tenant_id, product_id, license_id, device_id, device_key_id, session_epoch, status, refresh_token_hash_hex, prev_refresh_token_hash_hex, prev_refresh_grace_until_unix, cached_lease_envelope_json, issued_at_unix, not_before_unix, expires_at_unix, grace_seconds, client_build, updated_at_unix)
                  VALUES (@id, @tid, @pid, @lid, @did, @dk, @ep, 0, @rth, NULL, NULL, @env, @iss, @nbf, @exp, @gr, @bld, @u)",
                new Dictionary<string, object?>
                {
                    ["@id"] = session.Id, ["@tid"] = tenantId, ["@pid"] = productId, ["@lid"] = licenseId,
                    ["@did"] = dev.Id, ["@dk"] = deviceKeyId, ["@ep"] = lic.SessionEpoch,
                    ["@rth"] = session.RefreshTokenHashHex, ["@env"] = signedEnvelopeJson,
                    ["@iss"] = issuedAtUnix, ["@nbf"] = notBeforeUnix, ["@exp"] = expiresAtUnix,
                    ["@gr"] = graceSeconds, ["@bld"] = clientBuild, ["@u"] = nowUnix,
                }, token);

            return new ActivationCommitResult(true, null, dev, session);
        }, ct);

    /// <summary>
    /// Phase 1 of atomic renewal: validates license, device status, renewal grace window, and refresh token
    /// WITHOUT mutating refresh_token_hash prior to signing. Handles same-device retry inside grace idempotently.
    /// </summary>
    public Task<RenewPreparation> PrepareRenewAsync(
        string tenantId, string leaseId, string deviceKeyId, string presentedRefreshTokenHashHex,
        string clientBuild, long nowUnix, int notBeforeLeewaySeconds, bool strictEpochBumpOnReplay,
        CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var sess = await QuerySingleAsync(conn, tx,
                SelectSessionSql + " WHERE tenant_id = @tid AND id = @id" + LicenseRowLockClause,
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = leaseId },
                ReadSession, token);
            if (sess is null)
                return new RenewPreparation(RenewPrepOutcome.Rejected, "session_not_found", null, null, null, null, null, 0, 0, 0);

            if (sess.Status != SessionStatus.Active)
                return new RenewPreparation(RenewPrepOutcome.Rejected, "session_not_active", null, null, null, sess, null, 0, 0, 0);

            var lic = await QuerySingleAsync(conn, tx,
                SelectLicenseSql + " WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = sess.LicenseId },
                ReadLicense, token);
            if (lic is null)
                return new RenewPreparation(RenewPrepOutcome.Rejected, "license_not_found", null, null, null, sess, null, 0, 0, 0);

            var licErr = ValidateLicenseUsable(lic, nowUnix);
            if (licErr is not null)
                return new RenewPreparation(RenewPrepOutcome.Rejected, licErr, null, lic, null, sess, null, 0, 0, 0);

            if (lic.SessionEpoch != sess.SessionEpoch)
                return new RenewPreparation(RenewPrepOutcome.Rejected, "session_epoch_revoked", null, lic, null, sess, null, 0, 0, 0);

            var dev = await QuerySingleAsync(conn, tx,
                SelectDeviceSql + " WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = sess.DeviceId },
                ReadDevice, token);
            if (dev is null || dev.Status != DeviceStatus.Active)
                return new RenewPreparation(RenewPrepOutcome.Rejected, "device_not_active", null, lic, dev, sess, null, 0, 0, 0);

            var prod = await QuerySingleAsync(conn, tx,
                "SELECT id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix FROM products WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = sess.ProductId },
                ReadProduct, token);
            if (prod is null)
                return new RenewPreparation(RenewPrepOutcome.Rejected, "product_not_found", null, lic, dev, sess, null, 0, 0, 0);

            if (!IsBuildAllowed(prod, clientBuild))
                return new RenewPreparation(RenewPrepOutcome.Rejected, "client_build_not_accepted", prod, lic, dev, sess, null, 0, 0, 0);

            var presented = presentedRefreshTokenHashHex.ToLowerInvariant();
            if (!ConstantTime.EqualsHex(sess.DeviceKeyId, deviceKeyId))
            {
                // Device mismatch on refresh token -> treat as token theft on THIS session only
                await RevokeSessionOnReplayAsync(conn, tx, tenantId, sess, strictEpochBumpOnReplay, nowUnix, token);
                return new RenewPreparation(RenewPrepOutcome.RefreshReplayRevoked, "device_key_mismatch", prod, lic, dev, sess, null, 0, 0, 0);
            }

            // Honor GraceSeconds properly!
            if (!TimePolicy.IsWithinRenewalGrace(sess.ExpiresAtUnix, sess.GraceSeconds, nowUnix))
                return new RenewPreparation(RenewPrepOutcome.Rejected, "lease_expired_beyond_grace", prod, lic, dev, sess, null, 0, 0, 0);

            // Idempotent network-retry window for the exact same verified device
            if (!string.IsNullOrEmpty(sess.PreviousRefreshTokenHashHex) && ConstantTime.EqualsHex(sess.PreviousRefreshTokenHashHex, presented))
            {
                if (sess.PreviousRefreshGraceUntilUnix.HasValue && nowUnix <= sess.PreviousRefreshGraceUntilUnix.Value && !string.IsNullOrEmpty(sess.CachedLeaseEnvelopeJson))
                {
                    return new RenewPreparation(
                        RenewPrepOutcome.IdempotentReplay, null, prod, lic, dev, sess,
                        sess.CachedLeaseEnvelopeJson, sess.IssuedAtUnix, sess.NotBeforeUnix, sess.ExpiresAtUnix);
                }

                await RevokeSessionOnReplayAsync(conn, tx, tenantId, sess, strictEpochBumpOnReplay, nowUnix, token);
                return new RenewPreparation(RenewPrepOutcome.RefreshReplayRevoked, "refresh_token_reused", prod, lic, dev, sess, null, 0, 0, 0);
            }

            if (!ConstantTime.EqualsHex(sess.RefreshTokenHashHex, presented))
                return new RenewPreparation(RenewPrepOutcome.Rejected, "invalid_refresh_token", prod, lic, dev, sess, null, 0, 0, 0);

            var ttl = lic.LeaseTtlSeconds > 0 ? lic.LeaseTtlSeconds : prod.DefaultLeaseTtlSeconds;
            var newExp = lic.ExpiresAtUnix.HasValue ? Math.Min(nowUnix + ttl, lic.ExpiresAtUnix.Value) : nowUnix + ttl;
            if (TimePolicy.IsExpired(newExp, nowUnix))
                return new RenewPreparation(RenewPrepOutcome.Rejected, "license_expired", prod, lic, dev, sess, null, 0, 0, 0);

            return new RenewPreparation(
                RenewPrepOutcome.ReadyToSign,
                null,
                prod,
                lic,
                dev,
                sess,
                null,
                nowUnix,
                TimePolicy.IssueNotBefore(nowUnix, notBeforeLeewaySeconds),
                newExp);
        }, ct);

    public Task<RenewCommitResult> CommitRenewAsync(
        string tenantId, string leaseId, string expectedOldRefreshTokenHashHex,
        string newRefreshTokenHashHex, long prevRefreshGraceUntilUnix,
        string signedEnvelopeJson, long issuedAtUnix, long notBeforeUnix,
        long expiresAtUnix, string clientBuild, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var changed = await ExecNonQueryAsync(conn, tx,
                @"UPDATE lease_sessions
                  SET prev_refresh_token_hash_hex = refresh_token_hash_hex,
                      prev_refresh_grace_until_unix = @pgu,
                      refresh_token_hash_hex = @newRth,
                      cached_lease_envelope_json = @env,
                      issued_at_unix = @iss,
                      not_before_unix = @nbf,
                      expires_at_unix = @exp,
                      client_build = @bld,
                      updated_at_unix = @u
                  WHERE tenant_id = @tid AND id = @id AND status = 0 AND refresh_token_hash_hex = @oldRth",
                new Dictionary<string, object?>
                {
                    ["@pgu"] = prevRefreshGraceUntilUnix,
                    ["@newRth"] = newRefreshTokenHashHex.ToLowerInvariant(),
                    ["@env"] = signedEnvelopeJson,
                    ["@iss"] = issuedAtUnix,
                    ["@nbf"] = notBeforeUnix,
                    ["@exp"] = expiresAtUnix,
                    ["@bld"] = clientBuild,
                    ["@u"] = nowUnix,
                    ["@tid"] = tenantId,
                    ["@id"] = leaseId,
                    ["@oldRth"] = expectedOldRefreshTokenHashHex.ToLowerInvariant(),
                }, token);
            if (changed != 1)
                return new RenewCommitResult(false, "concurrent_refresh_conflict", null);

            var sess = (await QuerySingleAsync(conn, tx,
                SelectSessionSql + " WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = leaseId },
                ReadSession, token))!;

            await ExecNonQueryAsync(conn, tx,
                "UPDATE devices SET last_seen_at_unix = @u, updated_at_unix = @u WHERE id = @did",
                new Dictionary<string, object?> { ["@u"] = nowUnix, ["@did"] = sess.DeviceId },
                token);

            return new RenewCommitResult(true, null, sess);
        }, ct);

    public Task<bool> DeactivateSessionAsync(string tenantId, string leaseId, string deviceKeyId, long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            var changed = await ExecNonQueryAsync(conn, tx,
                "UPDATE lease_sessions SET status = @rev, updated_at_unix = @u WHERE tenant_id = @tid AND id = @id AND device_key_id = @dk AND status = 0",
                new Dictionary<string, object?> { ["@rev"] = (int)SessionStatus.Revoked, ["@u"] = nowUnix, ["@tid"] = tenantId, ["@id"] = leaseId, ["@dk"] = deviceKeyId },
                token);
            return changed > 0;
        }, ct);

    /// <summary>
    /// Live database authorization check for every lease-scoped action (grants, content keys, offline checkout).
    /// Prevents revoked/banned licenses or unbound devices from minting fresh privileges during remaining lease TTL.
    /// </summary>
    public Task<LiveAuthorizationResult> AuthorizeLiveLeaseAsync(
        string tenantId, string leaseId, string deviceKeyId, long leaseEpoch, long nowUnix, CancellationToken ct = default) =>
        RunReadAsync(async (conn, token) =>
        {
            var sess = await QuerySingleAsync(conn, null,
                SelectSessionSql + " WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = leaseId },
                ReadSession, token);
            if (sess is null)
                return new LiveAuthorizationResult(false, "session_not_found", null, null, null, null);
            if (sess.Status != SessionStatus.Active)
                return new LiveAuthorizationResult(false, "session_revoked", null, null, null, sess);
            if (!ConstantTime.EqualsUtf8(sess.DeviceKeyId, deviceKeyId))
                return new LiveAuthorizationResult(false, "device_key_mismatch", null, null, null, sess);
            if (TimePolicy.IsExpired(sess.ExpiresAtUnix, nowUnix))
                return new LiveAuthorizationResult(false, "session_expired", null, null, null, sess);

            var lic = await QuerySingleAsync(conn, null,
                SelectLicenseSql + " WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = sess.LicenseId },
                ReadLicense, token);
            if (lic is null)
                return new LiveAuthorizationResult(false, "license_not_found", null, null, null, sess);
            var err = ValidateLicenseUsable(lic, nowUnix);
            if (err is not null)
                return new LiveAuthorizationResult(false, err, null, lic, null, sess);
            if (lic.SessionEpoch != leaseEpoch || lic.SessionEpoch != sess.SessionEpoch)
                return new LiveAuthorizationResult(false, "session_epoch_revoked", null, lic, null, sess);

            var dev = await QuerySingleAsync(conn, null,
                SelectDeviceSql + " WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = sess.DeviceId },
                ReadDevice, token);
            if (dev is null || dev.Status != DeviceStatus.Active)
                return new LiveAuthorizationResult(false, "device_not_active", null, lic, dev, sess);

            var prod = await QuerySingleAsync(conn, null,
                "SELECT id, tenant_id, code, name, default_max_seats, default_lease_ttl_seconds, default_grace_seconds, accepted_builds_json, require_build_allowlist, created_at_unix, updated_at_unix FROM products WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = sess.ProductId },
                ReadProduct, token);
            if (prod is null)
                return new LiveAuthorizationResult(false, "product_not_found", null, lic, dev, sess);

            return new LiveAuthorizationResult(true, null, prod, lic, dev, sess);
        }, ct);

    public Task<IReadOnlyList<LeaseSession>> ListSessionsAsync(string tenantId, string? licenseId = null, bool activeOnly = false, long nowUnix = 0, int limit = 200, CancellationToken ct = default) =>
        RunReadAsync((conn, token) =>
        {
            var capped = Math.Clamp(limit, 1, 1000);
            var clauses = new List<string> { "tenant_id = @tid" };
            var p = new Dictionary<string, object?> { ["@tid"] = tenantId, ["@lim"] = capped };
            if (!string.IsNullOrWhiteSpace(licenseId)) { clauses.Add("license_id = @lid"); p["@lid"] = licenseId; }
            if (activeOnly) { clauses.Add("status = 0 AND expires_at_unix > @now"); p["@now"] = nowUnix; }
            return QueryListAsync(conn, null,
                SelectSessionSql + " WHERE " + string.Join(" AND ", clauses) + " ORDER BY updated_at_unix DESC LIMIT @lim",
                p, ReadSession, token);
        }, ct);

    public Task<int> SweepExpiredSessionsAsync(long nowUnix, CancellationToken ct = default) =>
        RunWriteTxAsync((conn, tx, token) => ExecNonQueryAsync(conn, tx,
            "UPDATE lease_sessions SET status = @exp, updated_at_unix = @now WHERE status = 0 AND expires_at_unix <= @now",
            new Dictionary<string, object?> { ["@exp"] = (int)SessionStatus.Expired, ["@now"] = nowUnix },
            token), ct);

    public Task<AdminUser?> GetAdminUserByUsernameAsync(string username, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(conn, null,
            "SELECT id, tenant_id, username, password_hash, role, created_at_unix FROM admin_users WHERE username = @u",
            new Dictionary<string, object?> { ["@u"] = username.Trim().ToLowerInvariant() },
            ReadAdminUser, token), ct);

    public Task<AdminUser> EnsureAdminUserAsync(string tenantId, string username, string passwordHash, string role, long nowUnix, CancellationToken ct = default)
    {
        var clean = username.Trim().ToLowerInvariant();
        return RunWriteTxAsync(async (conn, tx, token) =>
        {
            var existing = await QuerySingleAsync(conn, tx,
                "SELECT id, tenant_id, username, password_hash, role, created_at_unix FROM admin_users WHERE username = @u",
                new Dictionary<string, object?> { ["@u"] = clean },
                ReadAdminUser, token);
            if (existing is not null) return existing;

            var user = new AdminUser(NewId("adm"), tenantId, clean, passwordHash, role, nowUnix);
            await ExecNonQueryAsync(conn, tx,
                "INSERT INTO admin_users (id, tenant_id, username, password_hash, role, created_at_unix) VALUES (@id, @tid, @u, @ph, @r, @ts) ON CONFLICT(username) DO NOTHING",
                new Dictionary<string, object?> { ["@id"] = user.Id, ["@tid"] = user.TenantId, ["@u"] = user.Username, ["@ph"] = user.PasswordHash, ["@r"] = user.Role, ["@ts"] = user.CreatedAtUnix },
                token);
            return (await QuerySingleAsync(conn, tx,
                "SELECT id, tenant_id, username, password_hash, role, created_at_unix FROM admin_users WHERE username = @u",
                new Dictionary<string, object?> { ["@u"] = clean },
                ReadAdminUser, token))!;
        }, ct);
    }

    public Task<AdminUser?> CreateAdminUserAsync(string tenantId, string username, string passwordHash, string role, long nowUnix, CancellationToken ct = default)
    {
        var clean = username.Trim().ToLowerInvariant();
        return RunWriteTxAsync(async (conn, tx, token) =>
        {
            var existing = await QuerySingleAsync(conn, tx,
                "SELECT id, tenant_id, username, password_hash, role, created_at_unix FROM admin_users WHERE username = @u",
                new Dictionary<string, object?> { ["@u"] = clean },
                ReadAdminUser, token);
            if (existing is not null) return null;

            var user = new AdminUser(NewId("adm"), tenantId, clean, passwordHash, role.Trim().ToLowerInvariant(), nowUnix);
            var inserted = await ExecNonQueryAsync(conn, tx,
                "INSERT INTO admin_users (id, tenant_id, username, password_hash, role, created_at_unix) VALUES (@id, @tid, @u, @ph, @r, @ts) ON CONFLICT(username) DO NOTHING",
                new Dictionary<string, object?> { ["@id"] = user.Id, ["@tid"] = user.TenantId, ["@u"] = user.Username, ["@ph"] = user.PasswordHash, ["@r"] = user.Role, ["@ts"] = user.CreatedAtUnix },
                token);
            return inserted == 1 ? user : null;
        }, ct);
    }

    public Task<IReadOnlyList<AdminUser>> ListAdminUsersAsync(string tenantId, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QueryListAsync(conn, null,
            "SELECT id, tenant_id, username, password_hash, role, created_at_unix FROM admin_users WHERE tenant_id = @tid ORDER BY created_at_unix ASC",
            new Dictionary<string, object?> { ["@tid"] = tenantId },
            ReadAdminUser, token), ct);

    public Task<bool> DeleteAdminUserAsync(string tenantId, string userId, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
            await ExecNonQueryAsync(conn, tx,
                "DELETE FROM admin_users WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = userId },
                token) > 0, ct);

    public Task<AdminSession> CreateAdminSessionAsync(AdminSession session, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            await ExecNonQueryAsync(conn, tx,
                @"INSERT INTO admin_sessions (id, tenant_id, user_id, username, role, token_hash_hex, csrf_token, issued_at_unix, expires_at_unix, step_up_expires_at_unix)
                  VALUES (@id, @tid, @uid, @un, @r, @th, @csrf, @iss, @exp, @su)",
                new Dictionary<string, object?>
                {
                    ["@id"] = session.Id, ["@tid"] = session.TenantId, ["@uid"] = session.UserId,
                    ["@un"] = session.Username, ["@r"] = session.Role, ["@th"] = session.TokenHashHex.ToLowerInvariant(),
                    ["@csrf"] = session.CsrfToken, ["@iss"] = session.IssuedAtUnix,
                    ["@exp"] = session.ExpiresAtUnix, ["@su"] = session.StepUpExpiresAtUnix,
                }, token);
            return session;
        }, ct);

    /// <summary>Strictly read-only SELECT: unauthenticated forged cookies NEVER trigger DB DELETE/UPDATE writes.</summary>
    public Task<AdminSession?> GetAdminSessionByTokenHashAsync(string tokenHashHex, long nowUnix, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QuerySingleAsync(conn, null,
            @"SELECT id, tenant_id, user_id, username, role, token_hash_hex, csrf_token, issued_at_unix, expires_at_unix, step_up_expires_at_unix
              FROM admin_sessions
              WHERE token_hash_hex = @th AND expires_at_unix > @now",
            new Dictionary<string, object?> { ["@th"] = tokenHashHex.ToLowerInvariant(), ["@now"] = nowUnix },
            ReadAdminSession, token), ct);

    public Task<bool> ExtendAdminStepUpAsync(string sessionId, long newStepUpExpiresAtUnix, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
            await ExecNonQueryAsync(conn, tx,
                "UPDATE admin_sessions SET step_up_expires_at_unix = @su WHERE id = @id",
                new Dictionary<string, object?> { ["@su"] = newStepUpExpiresAtUnix, ["@id"] = sessionId },
                token) == 1, ct);

    public Task DeleteAdminSessionAsync(string sessionId, CancellationToken ct = default) =>
        RunWriteTxAsync((conn, tx, token) => ExecNonQueryAsync(conn, tx,
            "DELETE FROM admin_sessions WHERE id = @id",
            new Dictionary<string, object?> { ["@id"] = sessionId },
            token), ct);

    public Task<WebhookEndpoint> CreateWebhookAsync(WebhookEndpoint webhook, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
        {
            await ExecNonQueryAsync(conn, tx,
                @"INSERT INTO webhooks (id, tenant_id, name, url, signing_secret, events_json, enabled, created_at_unix)
                  VALUES (@id, @tid, @name, @url, @sec, @ev, @en, @ts)",
                new Dictionary<string, object?>
                {
                    ["@id"] = webhook.Id, ["@tid"] = webhook.TenantId, ["@name"] = webhook.Name.Trim(),
                    ["@url"] = webhook.Url.Trim(), ["@sec"] = webhook.SigningSecret,
                    ["@ev"] = JsonSerializer.Serialize(webhook.Events), ["@en"] = BoolParam(webhook.Enabled),
                    ["@ts"] = webhook.CreatedAtUnix,
                }, token);
            return webhook;
        }, ct);

    public Task<bool> DeleteWebhookAsync(string tenantId, string webhookId, CancellationToken ct = default) =>
        RunWriteTxAsync(async (conn, tx, token) =>
            await ExecNonQueryAsync(conn, tx,
                "DELETE FROM webhooks WHERE tenant_id = @tid AND id = @id",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@id"] = webhookId },
                token) > 0, ct);

    public Task<IReadOnlyList<WebhookEndpoint>> ListWebhooksAsync(string tenantId, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QueryListAsync(conn, null,
            "SELECT id, tenant_id, name, url, signing_secret, events_json, enabled, created_at_unix FROM webhooks WHERE tenant_id = @tid ORDER BY created_at_unix DESC",
            new Dictionary<string, object?> { ["@tid"] = tenantId },
            ReadWebhook, token), ct);

    public Task RecordWebhookDeliveryAsync(WebhookDelivery delivery, CancellationToken ct = default) =>
        RunWriteTxAsync((conn, tx, token) => ExecNonQueryAsync(conn, tx,
            @"INSERT INTO webhook_deliveries (id, tenant_id, webhook_id, event_type, payload_json, http_status, succeeded, error_message, attempted_at_unix)
              VALUES (@id, @tid, @wid, @ev, @pl, @st, @ok, @err, @ts)",
            new Dictionary<string, object?>
            {
                ["@id"] = delivery.Id, ["@tid"] = delivery.TenantId, ["@wid"] = delivery.WebhookId,
                ["@ev"] = delivery.EventType, ["@pl"] = delivery.PayloadJson, ["@st"] = delivery.HttpStatus,
                ["@ok"] = BoolParam(delivery.Succeeded), ["@err"] = delivery.ErrorMessage, ["@ts"] = delivery.AttemptedAtUnix,
            }, token), ct);

    public Task<IReadOnlyList<WebhookDelivery>> ListWebhookDeliveriesAsync(string tenantId, int limit = 100, CancellationToken ct = default) =>
        RunReadAsync((conn, token) => QueryListAsync(conn, null,
            "SELECT id, tenant_id, webhook_id, event_type, payload_json, http_status, succeeded, error_message, attempted_at_unix FROM webhook_deliveries WHERE tenant_id = @tid ORDER BY attempted_at_unix DESC LIMIT @lim",
            new Dictionary<string, object?> { ["@tid"] = tenantId, ["@lim"] = Math.Clamp(limit, 1, 500) },
            ReadWebhookDelivery, token), ct);

    public Task<AuditEntry> AppendAuditAsync(
        string tenantId, string actorKind, string actorId, string action,
        string targetType, string targetId, string? detailJson, long occurredAtUnix, CancellationToken ct = default) =>
        RunAuditWriteTxAsync(tenantId, async (conn, tx, token) =>
        {
            var last = await QuerySingleAsync(conn, tx,
                "SELECT sequence, entry_hash_hex FROM audit_log WHERE tenant_id = @tid ORDER BY sequence DESC LIMIT 1",
                new Dictionary<string, object?> { ["@tid"] = tenantId },
                r => (Seq: r.GetInt64(0), Hash: r.GetString(1)), token);

            var nextSeq = last == default ? 1L : last.Seq + 1L;
            var prevHash = last == default ? AuditChain.GenesisHashHex : last.Hash;

            // Normalize BEFORE hashing and persist the exact normalized values verbatim.
            var entry = AuditChain.CreateNormalized(nextSeq, tenantId, actorKind, actorId, action, targetType, targetId, detailJson, occurredAtUnix, prevHash);

            await ExecNonQueryAsync(conn, tx,
                @"INSERT INTO audit_log (sequence, tenant_id, actor_kind, actor_id, action, target_type, target_id, detail_json, occurred_at_unix, prev_hash_hex, entry_hash_hex)
                  VALUES (@seq, @tid, @ak, @aid, @act, @tt, @ti, @det, @ts, @prev, @hash)",
                new Dictionary<string, object?>
                {
                    ["@seq"] = entry.Sequence, ["@tid"] = entry.TenantId, ["@ak"] = entry.ActorKind,
                    ["@aid"] = entry.ActorId, ["@act"] = entry.Action, ["@tt"] = entry.TargetType,
                    ["@ti"] = entry.TargetId, ["@det"] = entry.DetailJson, ["@ts"] = entry.OccurredAtUnix,
                    ["@prev"] = entry.PrevHashHex, ["@hash"] = entry.EntryHashHex,
                }, token);
            return entry;
        }, ct);

    public Task<IReadOnlyList<AuditEntry>> ListAuditEntriesAsync(string tenantId, int limit = 500, bool ascending = false, CancellationToken ct = default) =>
        RunReadAsync((conn, token) =>
        {
            var order = ascending ? "ASC" : "DESC";
            return QueryListAsync(conn, null,
                $"SELECT sequence, tenant_id, actor_kind, actor_id, action, target_type, target_id, detail_json, occurred_at_unix, prev_hash_hex, entry_hash_hex FROM audit_log WHERE tenant_id = @tid ORDER BY sequence {order} LIMIT @lim",
                new Dictionary<string, object?> { ["@tid"] = tenantId, ["@lim"] = Math.Clamp(limit, 1, 5000) },
                ReadAuditEntry, token);
        }, ct);

    public Task<DashboardStats> GetDashboardStatsAsync(string tenantId, long nowUnix, CancellationToken ct = default) =>
        RunReadAsync(async (conn, token) =>
        {
            var p = new Dictionary<string, object?> { ["@tid"] = tenantId };
            var products = (int)await ExecScalarLongAsync(conn, null, "SELECT COUNT(*) FROM products WHERE tenant_id = @tid", p, token);
            var activeLic = (int)await ExecScalarLongAsync(conn, null, "SELECT COUNT(*) FROM licenses WHERE tenant_id = @tid AND status = 0 AND (expires_at_unix IS NULL OR expires_at_unix > @now)", new() { ["@tid"] = tenantId, ["@now"] = nowUnix }, token);
            var revLic = (int)await ExecScalarLongAsync(conn, null, "SELECT COUNT(*) FROM licenses WHERE tenant_id = @tid AND status IN (1, 2)", p, token);
            var activeDev = (int)await ExecScalarLongAsync(conn, null, "SELECT COUNT(*) FROM devices WHERE tenant_id = @tid AND status = 0", p, token);
            var activeSess = (int)await ExecScalarLongAsync(conn, null, "SELECT COUNT(*) FROM lease_sessions WHERE tenant_id = @tid AND status = 0 AND expires_at_unix > @now", new() { ["@tid"] = tenantId, ["@now"] = nowUnix }, token);
            var webhooks = (int)await ExecScalarLongAsync(conn, null, "SELECT COUNT(*) FROM webhooks WHERE tenant_id = @tid AND enabled = @en", new() { ["@tid"] = tenantId, ["@en"] = BoolParam(true) }, token);
            var audit = await ExecScalarLongAsync(conn, null, "SELECT COUNT(*) FROM audit_log WHERE tenant_id = @tid", p, token);
            return new DashboardStats(products, activeLic, revLic, activeDev, activeSess, webhooks, audit);
        }, ct);

    private static async Task RevokeSessionOnReplayAsync(DbConnection conn, DbTransaction tx, string tenantId, LeaseSession sess, bool strictEpochBump, long nowUnix, CancellationToken ct)
    {
        await ExecNonQueryAsync(conn, tx,
            "UPDATE lease_sessions SET status = @rev, updated_at_unix = @u WHERE tenant_id = @tid AND id = @id",
            new Dictionary<string, object?> { ["@rev"] = (int)SessionStatus.Revoked, ["@u"] = nowUnix, ["@tid"] = tenantId, ["@id"] = sess.Id },
            ct);
        if (strictEpochBump)
        {
            await ExecNonQueryAsync(conn, tx,
                "UPDATE licenses SET session_epoch = session_epoch + 1, updated_at_unix = @u WHERE tenant_id = @tid AND id = @lid",
                new Dictionary<string, object?> { ["@u"] = nowUnix, ["@tid"] = tenantId, ["@lid"] = sess.LicenseId },
                ct);
        }
    }

    private static string? ValidateLicenseUsable(License lic, long nowUnix)
    {
        if (lic.Status == LicenseStatus.Revoked) return "license_revoked";
        if (lic.Status == LicenseStatus.Suspended) return "license_suspended";
        if (lic.Status == LicenseStatus.Expired) return "license_expired";
        if (lic.ExpiresAtUnix.HasValue && TimePolicy.IsExpired(lic.ExpiresAtUnix.Value, nowUnix)) return "license_expired";
        return null;
    }

    private static bool IsBuildAllowed(Product prod, string clientBuild)
    {
        if (!prod.RequireBuildAllowlist) return true;
        var clean = (clientBuild ?? string.Empty).Trim();
        return clean.Length > 0 && prod.AcceptedBuilds.Contains(clean, StringComparer.OrdinalIgnoreCase);
    }

    private static List<string> NormalizeBuilds(IReadOnlyList<string> builds) =>
        builds.Where(b => !string.IsNullOrWhiteSpace(b)).Select(b => b.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(b => b, StringComparer.OrdinalIgnoreCase).ToList();

    public static string NewId(string prefix) => $"{prefix}_{Guid.NewGuid():N}";

    protected static async Task<int> ExecNonQueryAsync(DbConnection conn, DbTransaction? tx, string sql, Dictionary<string, object?>? parameters, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        AddParams(cmd, parameters);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<long> ExecScalarLongAsync(DbConnection conn, DbTransaction? tx, string sql, Dictionary<string, object?>? parameters, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        AddParams(cmd, parameters);
        var val = await cmd.ExecuteScalarAsync(ct);
        return val is null or DBNull ? 0L : Convert.ToInt64(val);
    }

    private static async Task<T?> QuerySingleAsync<T>(DbConnection conn, DbTransaction? tx, string sql, Dictionary<string, object?>? parameters, Func<DbDataReader, T> map, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        AddParams(cmd, parameters);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? map(reader) : default;
    }

    private static async Task<IReadOnlyList<T>> QueryListAsync<T>(DbConnection conn, DbTransaction? tx, string sql, Dictionary<string, object?>? parameters, Func<DbDataReader, T> map, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        AddParams(cmd, parameters);
        var list = new List<T>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            list.Add(map(reader));
        return list;
    }

    private static void AddParams(DbCommand cmd, Dictionary<string, object?>? parameters)
    {
        if (parameters is null) return;
        foreach (var kv in parameters)
        {
            var p = cmd.CreateParameter();
            p.ParameterName = kv.Key;
            p.Value = kv.Value ?? DBNull.Value;
            cmd.Parameters.Add(p);
        }
    }

    private static bool ReadBool(DbDataReader r, int i)
    {
        var v = r.GetValue(i);
        return v is bool b ? b : Convert.ToInt64(v) != 0;
    }

    private static int ReadInt(DbDataReader r, int i) => Convert.ToInt32(r.GetValue(i));
    private static string? ReadOptString(DbDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
    private static long? ReadOptLong(DbDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt64(i);

    private static IReadOnlyList<string> ParseStringList(string json)
    {
        try { return JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>(); }
        catch { return Array.Empty<string>(); }
    }

    private const string SelectLicenseSql =
        "SELECT id, tenant_id, product_id, key_hash_hex, key_prefix, label, status, max_seats, lease_ttl_seconds, grace_seconds, session_epoch, expires_at_unix, metadata_json, created_at_unix, updated_at_unix FROM licenses";
    private const string SelectDeviceSql =
        "SELECT id, tenant_id, license_id, device_key_id, public_key_b64u, fingerprint_label, status, first_seen_at_unix, last_seen_at_unix, updated_at_unix FROM devices";
    private const string SelectSessionSql =
        "SELECT id, tenant_id, product_id, license_id, device_id, device_key_id, session_epoch, status, refresh_token_hash_hex, prev_refresh_token_hash_hex, prev_refresh_grace_until_unix, cached_lease_envelope_json, issued_at_unix, not_before_unix, expires_at_unix, grace_seconds, client_build, updated_at_unix FROM lease_sessions";

    private static Tenant ReadTenant(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt64(3));
    private static Product ReadProduct(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt32(4), r.GetInt32(5), r.GetInt32(6), ParseStringList(r.GetString(7)), ReadBool(r, 8), r.GetInt64(9), r.GetInt64(10));
    private static License ReadLicense(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), (LicenseStatus)ReadInt(r, 6), r.GetInt32(7), r.GetInt32(8), r.GetInt32(9), r.GetInt64(10), ReadOptLong(r, 11), r.GetString(12), r.GetInt64(13), r.GetInt64(14));
    private static Device ReadDevice(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), (DeviceStatus)ReadInt(r, 6), r.GetInt64(7), r.GetInt64(8), r.GetInt64(9));
    private static LeaseSession ReadSession(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetInt64(6), (SessionStatus)ReadInt(r, 7), r.GetString(8), ReadOptString(r, 9), ReadOptLong(r, 10), ReadOptString(r, 11), r.GetInt64(12), r.GetInt64(13), r.GetInt64(14), r.GetInt32(15), r.GetString(16), r.GetInt64(17));
    private static ChallengeRecord ReadChallenge(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), ReadOptString(r, 4), r.GetInt64(5), r.GetInt64(6), ReadOptLong(r, 7));
    private static AdminUser ReadAdminUser(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetInt64(5));
    private static AdminSession ReadAdminSession(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetInt64(7), r.GetInt64(8), r.GetInt64(9));
    private static WebhookEndpoint ReadWebhook(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), ParseStringList(r.GetString(5)), ReadBool(r, 6), r.GetInt64(7));
    private static WebhookDelivery ReadWebhookDelivery(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetInt32(5), ReadBool(r, 6), ReadOptString(r, 7), r.GetInt64(8));
    private static AuditEntry ReadAuditEntry(DbDataReader r) => new(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetString(7), r.GetInt64(8), r.GetString(9), r.GetString(10));
}

public sealed class SqliteGateStore : RelationalGateStore
{
    private readonly string _connectionString;
    private readonly SemaphoreSlim _writeGate = new(1, 1);

    public SqliteGateStore(string databasePathOrConnectionString)
    {
        if (databasePathOrConnectionString.Contains('=', StringComparison.Ordinal))
        {
            _connectionString = databasePathOrConnectionString;
        }
        else
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(databasePathOrConnectionString));
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            _connectionString = new SqliteConnectionStringBuilder
            {
                DataSource = databasePathOrConnectionString,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Shared,
                DefaultTimeout = 10,
            }.ToString();
        }
    }

    public override string ProviderName => "sqlite";
    protected override string MigrationFolder => "sqlite";

    protected override async Task<DbConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);
        await ExecNonQueryAsync(conn, null, "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;", null, ct);
        return conn;
    }

    protected override async Task<T> RunReadAsync<T>(Func<DbConnection, CancellationToken, Task<T>> work, CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct);
        return await work(conn, ct);
    }

    protected override async Task<T> RunWriteTxAsync<T>(Func<DbConnection, DbTransaction, CancellationToken, Task<T>> work, CancellationToken ct)
    {
        await _writeGate.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var tx = await conn.BeginTransactionAsync(IsolationLevel.Serializable, ct);
            try
            {
                var result = await work(conn, tx, ct);
                await tx.CommitAsync(ct);
                return result;
            }
            catch
            {
                try { await tx.RollbackAsync(CancellationToken.None); } catch { /* preserve original exception */ }
                throw;
            }
        }
        finally
        {
            _writeGate.Release();
        }
    }
}

public sealed class PostgresGateStore : RelationalGateStore, IAsyncDisposable
{
    private readonly NpgsqlDataSource _dataSource;

    public PostgresGateStore(string connectionString)
    {
        _dataSource = NpgsqlDataSource.Create(connectionString);
    }

    public override string ProviderName => "postgres";
    protected override string MigrationFolder => "postgres";
    protected override string LicenseRowLockClause => " FOR UPDATE";
    protected override object BoolParam(bool value) => value;

    protected override async Task<DbConnection> OpenConnectionAsync(CancellationToken ct) =>
        await _dataSource.OpenConnectionAsync(ct);

    protected override async Task<T> RunReadAsync<T>(Func<DbConnection, CancellationToken, Task<T>> work, CancellationToken ct)
    {
        await using var conn = await _dataSource.OpenConnectionAsync(ct);
        return await work(conn, ct);
    }

    protected override Task<T> RunWriteTxAsync<T>(Func<DbConnection, DbTransaction, CancellationToken, Task<T>> work, CancellationToken ct) =>
        SerializableRetry.ExecuteAsync(
            async (_, token) =>
            {
                await using var conn = await _dataSource.OpenConnectionAsync(token);
                await using var tx = await conn.BeginTransactionAsync(IsolationLevel.Serializable, token);
                try
                {
                    var result = await work(conn, tx, token);
                    await tx.CommitAsync(token);
                    return result;
                }
                catch
                {
                    if (tx.Connection is not null)
                    {
                        try { await tx.RollbackAsync(CancellationToken.None); } catch { /* preserve original PostgresException (e.g. 40001) */ }
                    }
                    throw;
                }
            },
            ex => ex is PostgresException pg && SerializableRetry.IsRetryableSqlState(pg.SqlState),
            maxAttempts: 8,
            ct: ct);

    /// <summary>
    /// Serializes per-tenant hash-chain appends with READ COMMITTED + transaction-scoped advisory lock
    /// so each waiter observes the latest committed sequence without unique-key (23505) or SSI collisions.
    /// </summary>
    protected override async Task<T> RunAuditWriteTxAsync<T>(string tenantId, Func<DbConnection, DbTransaction, CancellationToken, Task<T>> work, CancellationToken ct)
    {
        await using var conn = await _dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct);
        try
        {
            await ExecNonQueryAsync(conn, tx, "SELECT pg_advisory_xact_lock(7148201, hashtext(@tid))",
                new Dictionary<string, object?> { ["@tid"] = tenantId }, ct);
            var result = await work(conn, tx, ct);
            await tx.CommitAsync(ct);
            return result;
        }
        catch
        {
            if (tx.Connection is not null)
            {
                try { await tx.RollbackAsync(CancellationToken.None); } catch { /* preserve original PostgresException */ }
            }
            throw;
        }
    }

    public ValueTask DisposeAsync() => _dataSource.DisposeAsync();
}
