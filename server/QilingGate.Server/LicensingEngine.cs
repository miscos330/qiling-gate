using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using QilingGate.Domain;
using QilingGate.Signing;
using QilingGate.Storage;

namespace QilingGate.Server;

public sealed record ApiOutcome<T>(bool Ok, int StatusCode, string? Error, T? Data)
{
    public static ApiOutcome<T> Success(T data, int status = 200) => new(true, status, null, data);
    public static ApiOutcome<T> Fail(int status, string error) => new(false, status, error, default);
}

public sealed record ChallengeDto(string ChallengeId, string Nonce, string Purpose, string Tenant, long ServerUnix, long IssuedAtUnix, long ExpiresAtUnix);

public sealed record ActivateCommand(
    string TenantSlug,
    string ProductCode,
    string LicenseKey,
    string ClientBuild,
    string FingerprintLabel,
    string ChallengeId,
    string Nonce,
    string DevicePublicKey,
    long TimestampUnix,
    string Signature);

public sealed record LeaseResponseDto(
    string LeaseId,
    string DeviceKeyId,
    SignedEnvelope Envelope,
    string? RefreshToken,
    bool IdempotentReplay,
    long ServerUnix);

public sealed record RenewCommand(
    string TenantSlug,
    string LeaseId,
    string RefreshToken,
    string ClientBuild,
    string ChallengeId,
    string Nonce,
    string DevicePublicKey,
    long TimestampUnix,
    string Signature);

public sealed record DeactivateCommand(
    string TenantSlug,
    string LeaseId,
    string ChallengeId,
    string Nonce,
    string DevicePublicKey,
    long TimestampUnix,
    string Signature);

public sealed record ArtifactGrantCommand(
    string TenantSlug,
    SignedEnvelope LeaseEnvelope,
    string ArtifactPath,
    string ArtifactSha256Hex,
    bool OneShot,
    int TtlSeconds,
    string ChallengeId,
    string Nonce,
    string DevicePublicKey,
    long TimestampUnix,
    string Signature);

public sealed record ArtifactGrantResponseDto(
    string TokenId,
    string ShardHint,
    SignedEnvelope GrantEnvelope,
    long ServerUnix);

public sealed record ContentKeyCommand(
    string TenantSlug,
    SignedEnvelope LeaseEnvelope,
    string RecipientEcdhPublicKeySpkiBase64Url,
    string ContentKeyBase64Url,
    string ChallengeId,
    string Nonce,
    string DevicePublicKey,
    long TimestampUnix,
    string Signature);

public sealed record OfflineCheckoutCommand(
    string TenantSlug,
    SignedEnvelope LeaseEnvelope,
    int DurationSeconds,
    string ChallengeId,
    string Nonce,
    string DevicePublicKey,
    long TimestampUnix,
    string Signature);

public sealed class LicensingEngine
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DictionaryKeyPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    private readonly IGateStore _store;
    private readonly ISignerAdapter _signer;
    private readonly KeyHasher _hasher;
    private readonly ServerOptions _options;
    private readonly TimeProvider _clock;
    private readonly WebhookDispatcher? _webhooks;

    public LicensingEngine(
        IGateStore store,
        ISignerAdapter signer,
        KeyHasher hasher,
        ServerOptions options,
        TimeProvider? clock = null,
        WebhookDispatcher? webhooks = null)
    {
        _store = store;
        _signer = signer;
        _hasher = hasher;
        _options = options;
        _clock = clock ?? TimeProvider.System;
        _webhooks = webhooks;
    }

    private long Now => _clock.GetUtcNow().ToUnixTimeSeconds();

    public async Task<ApiOutcome<ChallengeDto>> IssueChallengeAsync(string tenantSlug, string purpose, string? expectedDeviceKeyId, CancellationToken ct)
    {
        var cleanPurpose = (purpose ?? string.Empty).Trim().ToLowerInvariant();
        if (cleanPurpose is not ("activate" or "renew" or "deactivate" or "artifact_grant" or "content_key" or "offline_checkout"))
            return ApiOutcome<ChallengeDto>.Fail(400, "unsupported_challenge_purpose");

        var tenant = await _store.GetTenantBySlugAsync(tenantSlug, ct);
        if (tenant is null)
            return ApiOutcome<ChallengeDto>.Fail(404, "tenant_not_found");

        var now = Now;
        var rec = new ChallengeRecord(
            RelationalGateStore.NewId("chg"),
            tenant.Id,
            cleanPurpose,
            Base64Url.Encode(RandomNumberGenerator.GetBytes(24)),
            string.IsNullOrWhiteSpace(expectedDeviceKeyId) ? null : expectedDeviceKeyId.Trim(),
            now,
            now + _options.ChallengeTtlSeconds,
            null);

        await _store.CreateChallengeAsync(rec, ct);
        return ApiOutcome<ChallengeDto>.Success(new ChallengeDto(rec.Id, rec.NonceBase64Url, rec.Purpose, tenant.Slug, now, rec.IssuedAtUnix, rec.ExpiresAtUnix));
    }

    public async Task<ApiOutcome<LeaseResponseDto>> ActivateAsync(ActivateCommand cmd, CancellationToken ct)
    {
        var now = Now;
        var tenant = await _store.GetTenantBySlugAsync(cmd.TenantSlug, ct);
        if (tenant is null) return ApiOutcome<LeaseResponseDto>.Fail(404, "tenant_not_found");

        // Validate PoP with body digest BEFORE mutating license seats (and check tenant BEFORE consuming challenge!)
        var bodyDigest = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode(
            cmd.ProductCode.Trim().ToLowerInvariant(),
            KeyHasher.NormalizeLicenseKey(cmd.LicenseKey),
            cmd.ClientBuild.Trim(),
            cmd.FingerprintLabel.Trim()));

        var chRes = await _store.ConsumeChallengeAsync(tenant.Id, "activate", cmd.ChallengeId, now, ct);
        if (!chRes.Ok || chRes.Challenge is null)
            return ApiOutcome<LeaseResponseDto>.Fail(401, chRes.Error ?? "invalid_challenge");

        var pop = ProofOfPossession.Verify(
            new ProofOfPossession.Request("activate", tenant.Slug, cmd.ChallengeId, cmd.Nonce, cmd.DevicePublicKey, cmd.TimestampUnix, bodyDigest, cmd.Signature),
            "activate", chRes.Challenge.Id, chRes.Challenge.NonceBase64Url, now, _options.MaxClockSkewSeconds);
        if (!pop.Ok || pop.DeviceKeyId is null)
            return ApiOutcome<LeaseResponseDto>.Fail(401, pop.Error ?? "pop_failed");

        if (!string.IsNullOrEmpty(chRes.Challenge.ExpectedDeviceKeyId) && !ConstantTime.EqualsUtf8(chRes.Challenge.ExpectedDeviceKeyId, pop.DeviceKeyId))
            return ApiOutcome<LeaseResponseDto>.Fail(401, "device_key_mismatch");

        var keyHash = _hasher.HashLicenseKey(cmd.LicenseKey);

        // Phase 1: Read-only prepare (NO locks!)
        var prep = await _store.PrepareActivateAsync(tenant.Id, keyHash, cmd.ProductCode, pop.DeviceKeyId, cmd.ClientBuild.Trim(), now, _options.NotBeforeLeewaySeconds, ct);
        if (!prep.Ok || prep.Product is null || prep.License is null || prep.ProposedLeaseId is null)
            return ApiOutcome<LeaseResponseDto>.Fail(MapErrorToStatus(prep.Error), prep.Error ?? "activation_rejected");

        // Phase 2: Sign Ed25519 lease strictly OUTSIDE any DB transaction/lock!
        var payload = new SignedLeasePayload(
            Version: 2,
            LeaseId: prep.ProposedLeaseId,
            TenantId: tenant.Id,
            ProductCode: prep.Product.Code,
            LicenseId: prep.License.Id,
            DeviceKeyId: pop.DeviceKeyId,
            SessionEpoch: prep.License.SessionEpoch,
            IssuedAtUnix: prep.IssuedAtUnix,
            NotBeforeUnix: prep.NotBeforeUnix,
            ExpiresAtUnix: prep.ExpiresAtUnix,
            GraceSeconds: prep.GraceSeconds,
            ClientBuild: cmd.ClientBuild.Trim(),
            Offline: false);
        var envelope = await _signer.SignPayloadAsync(JsonSerializer.SerializeToUtf8Bytes(payload, JsonOpts), ct);
        var envelopeJson = JsonSerializer.Serialize(envelope, JsonOpts);

        var refreshPlain = KeyHasher.GenerateOpaqueToken("rft", 32);
        var refreshHash = _hasher.HashRefreshToken(refreshPlain);

        // Phase 3: Atomic commit locking ONLY the license row (never products!)
        var commit = await _store.CommitActivateAsync(
            tenant.Id, prep.License.Id, prep.Product.Id, prep.ProposedLeaseId,
            pop.DeviceKeyId, cmd.DevicePublicKey.Trim(), cmd.FingerprintLabel.Trim(),
            cmd.ClientBuild.Trim(), refreshHash, envelopeJson,
            prep.License.SessionEpoch, prep.IssuedAtUnix, prep.NotBeforeUnix, prep.ExpiresAtUnix, prep.GraceSeconds, now, ct);

        if (!commit.Ok || commit.Session is null)
            return ApiOutcome<LeaseResponseDto>.Fail(MapErrorToStatus(commit.Error), commit.Error ?? "activation_commit_failed");

        await _store.AppendAuditAsync(tenant.Id, "device", pop.DeviceKeyId, "lease.activated", "license", prep.License.Id,
            JsonSerializer.Serialize(new { lease_id = commit.Session.Id, product = prep.Product.Code, build = cmd.ClientBuild.Trim() }), now, ct);
        FireWebhook(tenant.Id, "lease.activated", new { license_id = prep.License.Id, lease_id = commit.Session.Id, device_key_id = pop.DeviceKeyId, product = prep.Product.Code });

        return ApiOutcome<LeaseResponseDto>.Success(new LeaseResponseDto(commit.Session.Id, pop.DeviceKeyId, envelope, refreshPlain, false, now));
    }

    public async Task<ApiOutcome<LeaseResponseDto>> RenewAsync(RenewCommand cmd, CancellationToken ct)
    {
        var now = Now;
        var tenant = await _store.GetTenantBySlugAsync(cmd.TenantSlug, ct);
        if (tenant is null) return ApiOutcome<LeaseResponseDto>.Fail(404, "tenant_not_found");

        var bodyDigest = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode(cmd.LeaseId.Trim(), cmd.RefreshToken, cmd.ClientBuild.Trim()));

        var chRes = await _store.ConsumeChallengeAsync(tenant.Id, "renew", cmd.ChallengeId, now, ct);
        if (!chRes.Ok || chRes.Challenge is null)
            return ApiOutcome<LeaseResponseDto>.Fail(401, chRes.Error ?? "invalid_challenge");

        var pop = ProofOfPossession.Verify(
            new ProofOfPossession.Request("renew", tenant.Slug, cmd.ChallengeId, cmd.Nonce, cmd.DevicePublicKey, cmd.TimestampUnix, bodyDigest, cmd.Signature),
            "renew", chRes.Challenge.Id, chRes.Challenge.NonceBase64Url, now, _options.MaxClockSkewSeconds);
        if (!pop.Ok || pop.DeviceKeyId is null)
            return ApiOutcome<LeaseResponseDto>.Fail(401, pop.Error ?? "pop_failed");

        var presentedHash = _hasher.HashRefreshToken(cmd.RefreshToken);

        // Phase 1: Validate WITHOUT mutating current refresh token hash!
        var prep = await _store.PrepareRenewAsync(
            tenant.Id, cmd.LeaseId.Trim(), pop.DeviceKeyId, presentedHash,
            cmd.ClientBuild.Trim(), now, _options.NotBeforeLeewaySeconds, _options.StrictEpochBumpOnRefreshReplay, ct);

        if (prep.Outcome == RenewPrepOutcome.IdempotentReplay && !string.IsNullOrEmpty(prep.CachedEnvelopeJson))
        {
            var cachedEnv = JsonSerializer.Deserialize<SignedEnvelope>(prep.CachedEnvelopeJson, JsonOpts)!;
            return ApiOutcome<LeaseResponseDto>.Success(new LeaseResponseDto(cmd.LeaseId.Trim(), pop.DeviceKeyId, cachedEnv, null, true, now));
        }

        if (prep.Outcome == RenewPrepOutcome.RefreshReplayRevoked)
        {
            await _store.AppendAuditAsync(tenant.Id, "device", pop.DeviceKeyId, "lease.replay_revoked", "session", cmd.LeaseId.Trim(),
                JsonSerializer.Serialize(new { reason = prep.Error, strict_epoch_bump = _options.StrictEpochBumpOnRefreshReplay }), now, ct);
            return ApiOutcome<LeaseResponseDto>.Fail(401, prep.Error ?? "refresh_token_reused");
        }

        if (prep.Outcome != RenewPrepOutcome.ReadyToSign || prep.Product is null || prep.License is null || prep.Session is null)
            return ApiOutcome<LeaseResponseDto>.Fail(MapErrorToStatus(prep.Error), prep.Error ?? "renew_rejected");

        // Phase 2: Sign BEFORE rotating refresh_token_hash! If signer fails/throws, DB state is untouched!
        var payload = new SignedLeasePayload(
            Version: 2,
            LeaseId: prep.Session.Id,
            TenantId: tenant.Id,
            ProductCode: prep.Product.Code,
            LicenseId: prep.License.Id,
            DeviceKeyId: pop.DeviceKeyId,
            SessionEpoch: prep.License.SessionEpoch,
            IssuedAtUnix: prep.IssuedAtUnix,
            NotBeforeUnix: prep.NotBeforeUnix,
            ExpiresAtUnix: prep.ExpiresAtUnix,
            GraceSeconds: prep.Session.GraceSeconds,
            ClientBuild: cmd.ClientBuild.Trim(),
            Offline: false);
        var envelope = await _signer.SignPayloadAsync(JsonSerializer.SerializeToUtf8Bytes(payload, JsonOpts), ct);
        var envelopeJson = JsonSerializer.Serialize(envelope, JsonOpts);

        var newRefreshPlain = KeyHasher.GenerateOpaqueToken("rft", 32);
        var newRefreshHash = _hasher.HashRefreshToken(newRefreshPlain);
        var graceUntil = now + _options.RefreshReplayGraceSeconds;

        // Phase 3: Atomic CAS swap
        var commit = await _store.CommitRenewAsync(
            tenant.Id, prep.Session.Id, presentedHash, newRefreshHash, graceUntil,
            envelopeJson, prep.IssuedAtUnix, prep.NotBeforeUnix, prep.ExpiresAtUnix, cmd.ClientBuild.Trim(), now, ct);
        if (!commit.Ok)
            return ApiOutcome<LeaseResponseDto>.Fail(409, commit.Error ?? "concurrent_refresh_conflict");

        await _store.AppendAuditAsync(tenant.Id, "device", pop.DeviceKeyId, "lease.renewed", "session", prep.Session.Id,
            JsonSerializer.Serialize(new { expires_at_unix = prep.ExpiresAtUnix }), now, ct);

        return ApiOutcome<LeaseResponseDto>.Success(new LeaseResponseDto(prep.Session.Id, pop.DeviceKeyId, envelope, newRefreshPlain, false, now));
    }

    public async Task<ApiOutcome<object>> DeactivateAsync(DeactivateCommand cmd, CancellationToken ct)
    {
        var now = Now;
        var tenant = await _store.GetTenantBySlugAsync(cmd.TenantSlug, ct);
        if (tenant is null) return ApiOutcome<object>.Fail(404, "tenant_not_found");

        var bodyDigest = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode(cmd.LeaseId.Trim()));
        var chRes = await _store.ConsumeChallengeAsync(tenant.Id, "deactivate", cmd.ChallengeId, now, ct);
        if (!chRes.Ok || chRes.Challenge is null)
            return ApiOutcome<object>.Fail(401, chRes.Error ?? "invalid_challenge");

        var pop = ProofOfPossession.Verify(
            new ProofOfPossession.Request("deactivate", tenant.Slug, cmd.ChallengeId, cmd.Nonce, cmd.DevicePublicKey, cmd.TimestampUnix, bodyDigest, cmd.Signature),
            "deactivate", chRes.Challenge.Id, chRes.Challenge.NonceBase64Url, now, _options.MaxClockSkewSeconds);
        if (!pop.Ok || pop.DeviceKeyId is null)
            return ApiOutcome<object>.Fail(401, pop.Error ?? "pop_failed");

        var deactivated = await _store.DeactivateSessionAsync(tenant.Id, cmd.LeaseId.Trim(), pop.DeviceKeyId, now, ct);
        if (!deactivated) return ApiOutcome<object>.Fail(404, "active_session_not_found");

        await _store.AppendAuditAsync(tenant.Id, "device", pop.DeviceKeyId, "lease.deactivated", "session", cmd.LeaseId.Trim(), "{}", now, ct);
        FireWebhook(tenant.Id, "lease.deactivated", new { lease_id = cmd.LeaseId.Trim(), device_key_id = pop.DeviceKeyId });
        return ApiOutcome<object>.Success(new { deactivated = true, lease_id = cmd.LeaseId.Trim(), server_unix = now });
    }

    public async Task<ApiOutcome<ArtifactGrantResponseDto>> IssueArtifactGrantAsync(ArtifactGrantCommand cmd, CancellationToken ct)
    {
        var now = Now;
        if (string.IsNullOrWhiteSpace(cmd.ArtifactPath) || cmd.ArtifactPath.Contains("..", StringComparison.Ordinal))
            return ApiOutcome<ArtifactGrantResponseDto>.Fail(400, "invalid_artifact_path");
        if (string.IsNullOrWhiteSpace(cmd.ArtifactSha256Hex) || cmd.ArtifactSha256Hex.Trim().Length != 64)
            return ApiOutcome<ArtifactGrantResponseDto>.Fail(400, "invalid_artifact_sha256");

        var bodyDigest = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode(cmd.ArtifactPath.Trim(), cmd.ArtifactSha256Hex.Trim().ToLowerInvariant(), cmd.OneShot ? "1" : "0"));
        var auth = await VerifyLiveLeaseActionAsync(cmd.TenantSlug, "artifact_grant", cmd.LeaseEnvelope, cmd.ChallengeId, cmd.Nonce, cmd.DevicePublicKey, cmd.TimestampUnix, bodyDigest, cmd.Signature, now, ct);
        if (!auth.Ok || auth.Data is null)
            return ApiOutcome<ArtifactGrantResponseDto>.Fail(auth.StatusCode, auth.Error ?? "unauthorized");

        var (tenant, prod, lic, dev) = auth.Data;
        var tokenId = KeyHasher.GenerateOpaqueToken("agt", 24);
        var shardHint = TokenSharding.ComputeShardHex(tokenId);
        var ttl = Math.Clamp(cmd.TtlSeconds <= 0 ? 300 : cmd.TtlSeconds, 30, 3600);

        var grant = new ArtifactGrantPayload(
            Version: 2,
            TokenId: tokenId,
            ShardHint: shardHint,
            TenantId: tenant.Id,
            ProductCode: prod.Code,
            LicenseId: lic.Id,
            DeviceKeyId: dev.DeviceKeyId,
            SessionEpoch: lic.SessionEpoch,
            ArtifactPath: cmd.ArtifactPath.Trim(),
            ArtifactSha256Hex: cmd.ArtifactSha256Hex.Trim().ToLowerInvariant(),
            OneShot: cmd.OneShot,
            IssuedAtUnix: now,
            NotBeforeUnix: TimePolicy.IssueNotBefore(now, _options.NotBeforeLeewaySeconds),
            ExpiresAtUnix: now + ttl);

        var env = await _signer.SignPayloadAsync(JsonSerializer.SerializeToUtf8Bytes(grant, JsonOpts), ct);
        await _store.AppendAuditAsync(tenant.Id, "device", dev.DeviceKeyId, "artifact_grant.issued", "license", lic.Id,
            JsonSerializer.Serialize(new { token_id = tokenId, shard = shardHint, path = grant.ArtifactPath, one_shot = grant.OneShot }), now, ct);

        return ApiOutcome<ArtifactGrantResponseDto>.Success(new ArtifactGrantResponseDto(tokenId, shardHint, env, now));
    }

    public async Task<ApiOutcome<ContentKeyEnvelope>> IssueContentKeyEnvelopeAsync(ContentKeyCommand cmd, CancellationToken ct)
    {
        var now = Now;
        var bodyDigest = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode(cmd.RecipientEcdhPublicKeySpkiBase64Url.Trim()));
        var auth = await VerifyLiveLeaseActionAsync(cmd.TenantSlug, "content_key", cmd.LeaseEnvelope, cmd.ChallengeId, cmd.Nonce, cmd.DevicePublicKey, cmd.TimestampUnix, bodyDigest, cmd.Signature, now, ct);
        if (!auth.Ok || auth.Data is null)
            return ApiOutcome<ContentKeyEnvelope>.Fail(auth.StatusCode, auth.Error ?? "unauthorized");

        if (!Base64Url.TryDecode(cmd.RecipientEcdhPublicKeySpkiBase64Url, out var recipSpki))
            return ApiOutcome<ContentKeyEnvelope>.Fail(400, "invalid_recipient_ecdh_key");
        if (!Base64Url.TryDecode(cmd.ContentKeyBase64Url, out var contentKey) || contentKey.Length == 0 || contentKey.Length > 1024)
            return ApiOutcome<ContentKeyEnvelope>.Fail(400, "invalid_content_key");

        var (tenant, prod, lic, dev) = auth.Data;
        var aad = CanonicalRequest.Encode("qg-cek-v2", tenant.Id, prod.Code, lic.Id, dev.DeviceKeyId, lic.SessionEpoch.ToString());
        try
        {
            var sealedEnv = ContentEnvelopeCrypto.Seal(recipSpki, contentKey, aad);
            await _store.AppendAuditAsync(tenant.Id, "device", dev.DeviceKeyId, "content_key.sealed", "license", lic.Id,
                JsonSerializer.Serialize(new { product = prod.Code, bytes = contentKey.Length }), now, ct);
            return ApiOutcome<ContentKeyEnvelope>.Success(sealedEnv);
        }
        catch (CryptographicException)
        {
            return ApiOutcome<ContentKeyEnvelope>.Fail(400, "ecdh_seal_failed");
        }
    }

    public async Task<ApiOutcome<SignedEnvelope>> CheckoutOfflineLicenseAsync(OfflineCheckoutCommand cmd, CancellationToken ct)
    {
        var now = Now;
        var duration = Math.Clamp(cmd.DurationSeconds <= 0 ? 86_400 * 7 : cmd.DurationSeconds, 300, 86_400 * 90);
        var bodyDigest = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode("offline", duration.ToString()));
        var auth = await VerifyLiveLeaseActionAsync(cmd.TenantSlug, "offline_checkout", cmd.LeaseEnvelope, cmd.ChallengeId, cmd.Nonce, cmd.DevicePublicKey, cmd.TimestampUnix, bodyDigest, cmd.Signature, now, ct);
        if (!auth.Ok || auth.Data is null)
            return ApiOutcome<SignedEnvelope>.Fail(auth.StatusCode, auth.Error ?? "unauthorized");

        var (tenant, prod, lic, dev) = auth.Data;
        var exp = lic.ExpiresAtUnix.HasValue ? Math.Min(now + duration, lic.ExpiresAtUnix.Value) : now + duration;
        if (TimePolicy.IsExpired(exp, now))
            return ApiOutcome<SignedEnvelope>.Fail(403, "license_expired");

        var offlinePayload = new SignedLeasePayload(
            Version: 2,
            LeaseId: RelationalGateStore.NewId("ofl"),
            TenantId: tenant.Id,
            ProductCode: prod.Code,
            LicenseId: lic.Id,
            DeviceKeyId: dev.DeviceKeyId,
            SessionEpoch: lic.SessionEpoch,
            IssuedAtUnix: now,
            NotBeforeUnix: TimePolicy.IssueNotBefore(now, _options.NotBeforeLeewaySeconds),
            ExpiresAtUnix: exp,
            GraceSeconds: 0,
            ClientBuild: "offline",
            Offline: true);
        var env = await _signer.SignPayloadAsync(JsonSerializer.SerializeToUtf8Bytes(offlinePayload, JsonOpts), ct);
        await _store.AppendAuditAsync(tenant.Id, "device", dev.DeviceKeyId, "offline_license.checked_out", "license", lic.Id,
            JsonSerializer.Serialize(new { expires_at_unix = exp }), now, ct);
        return ApiOutcome<SignedEnvelope>.Success(env);
    }

    public async Task<(bool Valid, string? Error, SignedLeasePayload? Payload)> VerifySignedLeaseStatelessAsync(SignedEnvelope envelope, long? atUnix = null, CancellationToken ct = default)
    {
        var sigOk = await _signer.VerifyEnvelopeAsync(envelope, ct);
        if (!sigOk) return (false, "invalid_envelope_signature", null);

        if (!Base64Url.TryDecode(envelope.PayloadBase64Url, out var payloadBytes))
            return (false, "invalid_payload_encoding", null);

        SignedLeasePayload? payload;
        try { payload = JsonSerializer.Deserialize<SignedLeasePayload>(payloadBytes, JsonOpts); }
        catch (JsonException) { return (false, "invalid_payload_json", null); }
        if (payload is null || payload.Version != 2)
            return (false, "unsupported_payload_version", null);

        var now = atUnix ?? Now;
        if (!TimePolicy.IsActiveWindow(payload.NotBeforeUnix, payload.ExpiresAtUnix, now, _options.MaxClockSkewSeconds))
            return (false, "lease_outside_time_window", payload);

        return (true, null, payload);
    }

    private sealed record LiveLeaseContext(Tenant Tenant, Product Product, License License, Device Device);

    private async Task<ApiOutcome<LiveLeaseContext>> VerifyLiveLeaseActionAsync(
        string tenantSlug,
        string purpose,
        SignedEnvelope leaseEnvelope,
        string challengeId,
        string nonce,
        string devicePublicKey,
        long timestampUnix,
        string bodyDigest,
        string signature,
        long now,
        CancellationToken ct)
    {
        var tenant = await _store.GetTenantBySlugAsync(tenantSlug, ct);
        if (tenant is null) return ApiOutcome<LiveLeaseContext>.Fail(404, "tenant_not_found");

        var chRes = await _store.ConsumeChallengeAsync(tenant.Id, purpose, challengeId, now, ct);
        if (!chRes.Ok || chRes.Challenge is null)
            return ApiOutcome<LiveLeaseContext>.Fail(401, chRes.Error ?? "invalid_challenge");

        var pop = ProofOfPossession.Verify(
            new ProofOfPossession.Request(purpose, tenant.Slug, challengeId, nonce, devicePublicKey, timestampUnix, bodyDigest, signature),
            purpose, chRes.Challenge.Id, chRes.Challenge.NonceBase64Url, now, _options.MaxClockSkewSeconds);
        if (!pop.Ok || pop.DeviceKeyId is null)
            return ApiOutcome<LiveLeaseContext>.Fail(401, pop.Error ?? "pop_failed");

        var stateless = await VerifySignedLeaseStatelessAsync(leaseEnvelope, now, ct);
        if (!stateless.Valid || stateless.Payload is null)
            return ApiOutcome<LiveLeaseContext>.Fail(401, stateless.Error ?? "invalid_lease");

        if (!ConstantTime.EqualsUtf8(stateless.Payload.TenantId, tenant.Id))
            return ApiOutcome<LiveLeaseContext>.Fail(403, "lease_tenant_mismatch");

        if (!ConstantTime.EqualsUtf8(stateless.Payload.DeviceKeyId, pop.DeviceKeyId))
            return ApiOutcome<LiveLeaseContext>.Fail(403, "lease_device_mismatch");

        // CRITICAL FIX (#4): Always verify live revocation / epoch / device status in DB!
        var live = await _store.AuthorizeLiveLeaseAsync(tenant.Id, stateless.Payload.LeaseId, pop.DeviceKeyId, stateless.Payload.SessionEpoch, now, ct);
        if (!live.Allowed || live.Product is null || live.License is null || live.Device is null)
            return ApiOutcome<LiveLeaseContext>.Fail(403, live.Error ?? "lease_revoked");

        return ApiOutcome<LiveLeaseContext>.Success(new LiveLeaseContext(tenant, live.Product, live.License, live.Device));
    }

    private void FireWebhook(string tenantId, string eventType, object data)
    {
        if (_webhooks is null) return;
        _ = Task.Run(async () =>
        {
            try { await _webhooks.DispatchAsync(tenantId, eventType, data, CancellationToken.None); }
            catch { /* delivery failure already logged to webhook_deliveries */ }
        });
    }

    private static int MapErrorToStatus(string? error) => error switch
    {
        "product_not_found" or "license_not_found" or "session_not_found" or "tenant_not_found" => 404,
        "seat_limit_exceeded" or "session_epoch_changed_retry" or "concurrent_refresh_conflict" => 409,
        "invalid_license_key" or "invalid_refresh_token" or "refresh_token_reused" => 401,
        "license_revoked" or "license_suspended" or "license_expired" or "device_banned" or "device_not_active" or "session_not_active" or "client_build_not_accepted" or "session_epoch_revoked" or "lease_expired_beyond_grace" => 403,
        _ => 400,
    };
}
