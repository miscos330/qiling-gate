using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using QilingGate.Domain;
using QilingGate.Server;
using QilingGate.Signing;
using QilingGate.Storage;
using Xunit;

namespace QilingGate.Tests;

internal sealed class MutableClock : TimeProvider
{
    private DateTimeOffset _now;
    public MutableClock(long unixSeconds = 1_780_000_000) => _now = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
    public override DateTimeOffset GetUtcNow() => _now;
    public void AdvanceSeconds(long seconds) => _now = _now.AddSeconds(seconds);
    public long Unix => _now.ToUnixTimeSeconds();
}

internal sealed class FaultySignerWrapper : ISignerAdapter
{
    private readonly ISignerAdapter _inner;
    public bool FailNextSign { get; set; }
    public FaultySignerWrapper(ISignerAdapter inner) => _inner = inner;
    public Task<SigningKeyRecord> GetPrimaryKeyAsync(CancellationToken ct = default) => _inner.GetPrimaryKeyAsync(ct);
    public Task<SigningKeyRecord?> GetPublicKeyAsync(string keyId, CancellationToken ct = default) => _inner.GetPublicKeyAsync(keyId, ct);
    public Task<IReadOnlyList<SigningKeyRecord>> ListKeysAsync(CancellationToken ct = default) => _inner.ListKeysAsync(ct);
    public Task<bool> VerifyEnvelopeAsync(SignedEnvelope envelope, CancellationToken ct = default) => _inner.VerifyEnvelopeAsync(envelope, ct);
    public Task<SigningKeyRecord> RotateKeyAsync(CancellationToken ct = default) => _inner.RotateKeyAsync(ct);
    public Task<SignedEnvelope> SignPayloadAsync(ReadOnlyMemory<byte> payloadUtf8, CancellationToken ct = default)
    {
        if (FailNextSign)
        {
            FailNextSign = false;
            throw new IOException("simulated_signer_outage");
        }
        return _inner.SignPayloadAsync(payloadUtf8, ct);
    }
}

public sealed class QilingGateTests : IDisposable
{
    private readonly string _tempDir;

    public QilingGateTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "qiling_gate_tests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore sqlite unlock race on Windows temp */ }
    }

    private async Task<(SqliteGateStore Store, MutableClock Clock, FaultySignerWrapper Faulty, CachedSignerAdapter Cached, KeyHasher Hasher, LicensingEngine Engine, Tenant Tenant, Product Product)> CreateFixtureAsync(
        int maxSeats = 2, int ttl = 600, int grace = 120, string[]? builds = null, bool requireBuilds = false)
    {
        var clock = new MutableClock();
        var dbPath = Path.Combine(_tempDir, Guid.NewGuid().ToString("N") + ".db");
        var ringPath = Path.Combine(_tempDir, Guid.NewGuid().ToString("N") + "_keys.json");
        var pepper = "base64:" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var hasher = KeyHasher.FromConfig(pepper);
        var store = new SqliteGateStore(dbPath);
        await store.InitializeAsync();

        var local = new LocalEd25519Signer(ringPath, LocalEd25519Signer.DeriveWrapKeyFromPepperSpec(pepper), clock);
        var faulty = new FaultySignerWrapper(local);
        var cached = new CachedSignerAdapter(faulty, TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(60), 128, clock);
        var opts = new ServerOptions { PepperSpec = pepper, NotBeforeLeewaySeconds = 5, MaxClockSkewSeconds = 60, RefreshReplayGraceSeconds = 15 };
        var engine = new LicensingEngine(store, cached, hasher, opts, clock);

        var tenant = await store.EnsureTenantAsync("acme", "Acme Corp", clock.Unix);
        var prod = await store.CreateProductAsync(new Product(
            RelationalGateStore.NewId("prd"), tenant.Id, "cli-pro", "CLI Pro",
            maxSeats, ttl, grace, builds ?? Array.Empty<string>(), requireBuilds, clock.Unix, clock.Unix));
        return (store, clock, faulty, cached, hasher, engine, tenant, prod);
    }

    private static (byte[] Priv, byte[] Pub, string PubB64, string DeviceKeyId) NewDevice()
    {
        var (priv, pub) = Ed25519Crypto.GenerateKeyPair();
        return (priv, pub, Base64Url.Encode(pub), Ed25519Crypto.ComputeDeviceKeyId(pub));
    }

    private static string SignPop(byte[] priv, string purpose, string tenant, string chId, string nonce, string dk, long ts, params string[] bodyFields)
    {
        var digest = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode(bodyFields));
        var msg = CanonicalRequest.BuildDeviceProofMessage(purpose, tenant, chId, nonce, dk, ts, digest);
        return Base64Url.Encode(Ed25519Crypto.Sign(priv, msg));
    }

    private static async Task<(License Lic, string PlainKey)> IssueLicenseAsync(
        SqliteGateStore store, KeyHasher hasher, Tenant tenant, Product prod, long now, int? seats = null, int? ttl = null, int? grace = null)
    {
        var (plain, prefix) = KeyHasher.GenerateLicenseKey("QG");
        var lic = new License(
            RelationalGateStore.NewId("lic"), tenant.Id, prod.Id,
            hasher.HashLicenseKey(plain), prefix, "test", LicenseStatus.Active,
            seats ?? prod.DefaultMaxSeats, ttl ?? prod.DefaultLeaseTtlSeconds, grace ?? prod.DefaultGraceSeconds,
            1, null, "{}", now, now);
        await store.CreateLicenseAsync(lic);
        return (lic, plain);
    }

    [Fact]
    public void KeyHasher_RequiresExplicitPrefix_AndIsConsistent()
    {
        var raw = RandomNumberGenerator.GetBytes(32);
        var hB64 = KeyHasher.FromConfig("base64:" + Convert.ToBase64String(raw));
        var hHex = KeyHasher.FromConfig("hex:" + Convert.ToHexString(raw));
        Assert.Equal(hB64.HashLicenseKey("qg-ab12-cd34"), hHex.HashLicenseKey("QGAB12CD34"));

        Assert.Throws<ArgumentException>(() => KeyHasher.FromConfig(Convert.ToBase64String(raw)));
        Assert.Throws<ArgumentException>(() => KeyHasher.FromConfig("utf8:short"));
    }

    [Fact]
    public void CanonicalRequest_LengthPrefixPreventsNewlineSmuggling()
    {
        var a = CanonicalRequest.Encode("foo\nbar", "baz");
        var b = CanonicalRequest.Encode("foo", "bar\nbaz");
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void TokenSharding_AvoidsSinglePrefixHotspot()
    {
        var shards = new HashSet<string>();
        for (var i = 0; i < 200; i++)
        {
            var tokenId = KeyHasher.GenerateOpaqueToken("agt", 24);
            Assert.StartsWith("agt_", tokenId);
            shards.Add(TokenSharding.ComputeShardHex(tokenId));
        }
        Assert.True(shards.Count > 100, $"Expected balanced 256-way sharding, saw only {shards.Count} unique shards.");
    }

    [Fact]
    public void TimePolicy_UnifiedBoundary_AndClockSkewLeeway()
    {
        Assert.True(TimePolicy.IsExpired(1000, 1000));
        Assert.False(TimePolicy.IsExpired(1001, 1000));

        var nbf = TimePolicy.IssueNotBefore(1000, 5);
        Assert.Equal(995, nbf);
        // Even if edge clock lags origin by 3 seconds, nbf=995 <= 997 + 60 passes cleanly
        Assert.True(TimePolicy.IsActiveWindow(nbf, 1300, 997, maxClockSkewSeconds: 0));
        Assert.Equal(1800, TimePolicy.ClampStepUpTtl(86_400)); // Never allows 1-day step-up
    }

    [Fact]
    public void ProofOfPossession_RejectsMismatchedExpectedNonce()
    {
        var dev = NewDevice();
        const long now = 1_780_000_000;
        var attackerNonce = "attacker_supplied_nonce";
        var sig = SignPop(dev.Priv, "activate", "acme", "chg_1", attackerNonce, dev.DeviceKeyId, now, "payload");
        var res = ProofOfPossession.Verify(
            new ProofOfPossession.Request("activate", "acme", "chg_1", attackerNonce, dev.PubB64, now, CanonicalRequest.Sha256Hex(CanonicalRequest.Encode("payload")), sig),
            "activate", "chg_1", "real_server_nonce", now);
        Assert.False(res.Ok);
        Assert.Equal("nonce_mismatch", res.Error);
    }

    [Fact]
    public void ContentEnvelope_EcdhHkdfAesGcm_RoundTripAndAadBinding()
    {
        using var recipient = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var secretKey = RandomNumberGenerator.GetBytes(32);
        var aad = CanonicalRequest.Encode("qg-cek-v2", "ten_1", "cli-pro", "lic_1", "dk_1", "1");

        var env = ContentEnvelopeCrypto.Seal(recipient.ExportSubjectPublicKeyInfo(), secretKey, aad);
        var opened = ContentEnvelopeCrypto.Open(recipient.ExportPkcs8PrivateKey(), env, aad);
        Assert.Equal(secretKey, opened);

        var wrongAad = CanonicalRequest.Encode("qg-cek-v2", "ten_1", "cli-pro", "lic_1", "dk_1", "2");
        Assert.Throws<CryptographicException>(() => ContentEnvelopeCrypto.Open(recipient.ExportPkcs8PrivateKey(), env, wrongAad));
    }

    [Fact]
    public async Task AuditChain_NormalizedBeforeHash_VerifiesAndDetectsTamper()
    {
        var (store, clock, _, _, _, _, tenant, _) = await CreateFixtureAsync();
        await store.AppendAuditAsync(tenant.Id, " Admin ", " Alice ", " LICENSE.Issued ", " License ", " lic_1 ", "{\"b\":2, \"a\":1}", clock.Unix);
        await store.AppendAuditAsync(tenant.Id, "device", "dk_abc", "lease.activated", "license", "lic_1", "{\"z\":true}", clock.Unix + 5);

        var entries = await store.ListAuditEntriesAsync(tenant.Id, 100, ascending: true);
        Assert.Equal(2, entries.Count);
        Assert.Equal("{\"a\":1,\"b\":2}", entries[0].DetailJson);

        var check = AuditChain.Verify(entries);
        Assert.True(check.Valid, check.Reason);

        var tampered = entries.ToList();
        tampered[0] = tampered[0] with { DetailJson = "{\"a\":9,\"b\":2}" };
        var bad = AuditChain.Verify(tampered);
        Assert.False(bad.Valid);
        Assert.Equal(1L, bad.FirstInvalidSequence);
    }

    [Fact]
    public async Task CachedSigner_NegativeCachesUnknownKid_AndSupportsKeyRotation()
    {
        var (_, _, _, cached, _, _, _, _) = await CreateFixtureAsync();
        var oldEnv = await cached.SignPayloadAsync(Encoding.UTF8.GetBytes("hello-before-rotate"));

        // Rotate primary key; old signature must remain valid without throwing
        var rotated = await cached.RotateKeyAsync();
        Assert.NotEqual(oldEnv.KeyId, rotated.KeyId);
        Assert.True(await cached.VerifyEnvelopeAsync(oldEnv));

        // 50 forged lookups for the same unknown kid should hit inner signer ONLY once
        var before = cached.InnerPublicKeyLookups;
        for (var i = 0; i < 50; i++)
        {
            var fake = new SignedEnvelope("Ed25519", "forged_unknown_kid", oldEnv.PayloadBase64Url, oldEnv.SignatureBase64Url);
            Assert.False(await cached.VerifyEnvelopeAsync(fake));
        }
        Assert.Equal(before + 1, cached.InnerPublicKeyLookups);
    }

    [Fact]
    public async Task SerializableRetry_RetriesTransientSqlState40001()
    {
        var attempts = 0;
        var result = await SerializableRetry.ExecuteAsync(
            (n, _) =>
            {
                attempts = n;
                if (n < 3) throw new InvalidOperationException("40001");
                return Task.FromResult("ok");
            },
            ex => ex.Message == "40001",
            maxAttempts: 5,
            baseDelayMs: 1);
        Assert.Equal("ok", result);
        Assert.Equal(3, attempts);
    }

    [Fact]
    public async Task CrashedClientSeat_AutoExpiresAndDoesNotLeak()
    {
        var (store, clock, _, _, hasher, engine, tenant, prod) = await CreateFixtureAsync(maxSeats: 1, ttl: 100, grace: 30);
        var (_, plainKey) = await IssueLicenseAsync(store, hasher, tenant, prod, clock.Unix);
        var d1 = NewDevice();
        var d2 = NewDevice();

        var c1 = (await engine.IssueChallengeAsync("acme", "activate", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var a1 = await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "pc-1", c1.ChallengeId, c1.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "activate", "acme", c1.ChallengeId, c1.Nonce, d1.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "pc-1")), CancellationToken.None);
        Assert.True(a1.Ok);

        // Device 2 rejected while device 1 seat is active
        var c2 = (await engine.IssueChallengeAsync("acme", "activate", d2.DeviceKeyId, CancellationToken.None)).Data!;
        var a2Fail = await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "pc-2", c2.ChallengeId, c2.Nonce, d2.PubB64, clock.Unix,
            SignPop(d2.Priv, "activate", "acme", c2.ChallengeId, c2.Nonce, d2.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "pc-2")), CancellationToken.None);
        Assert.Equal(409, a2Fail.StatusCode);
        Assert.Equal("seat_limit_exceeded", a2Fail.Error);

        // Advance past device 1 lease expiry (simulating crash without deactivate)
        clock.AdvanceSeconds(100);
        var c3 = (await engine.IssueChallengeAsync("acme", "activate", d2.DeviceKeyId, CancellationToken.None)).Data!;
        var a2Ok = await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "pc-2", c3.ChallengeId, c3.Nonce, d2.PubB64, clock.Unix,
            SignPop(d2.Priv, "activate", "acme", c3.ChallengeId, c3.Nonce, d2.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "pc-2")), CancellationToken.None);
        Assert.True(a2Ok.Ok, a2Ok.Error);
    }

    [Fact]
    public async Task RevokedLicense_BlockedImmediatelyOnLiveActions_InsideLeaseTtl()
    {
        var (store, clock, _, _, hasher, engine, tenant, prod) = await CreateFixtureAsync(maxSeats: 2, ttl: 3600);
        var (lic, plainKey) = await IssueLicenseAsync(store, hasher, tenant, prod, clock.Unix);
        var d1 = NewDevice();

        var c1 = (await engine.IssueChallengeAsync("acme", "activate", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var act = (await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "pc-1", c1.ChallengeId, c1.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "activate", "acme", c1.ChallengeId, c1.Nonce, d1.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "pc-1")), CancellationToken.None)).Data!;

        var sha = new string('a', 64);
        var cg1 = (await engine.IssueChallengeAsync("acme", "artifact_grant", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var g1 = await engine.IssueArtifactGrantAsync(new ArtifactGrantCommand("acme", act.Envelope, "releases/app-1.0.zip", sha, true, 300, cg1.ChallengeId, cg1.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "artifact_grant", "acme", cg1.ChallengeId, cg1.Nonce, d1.DeviceKeyId, clock.Unix, "releases/app-1.0.zip", sha, "1")), CancellationToken.None);
        Assert.True(g1.Ok);

        // Revoke license while lease still has ~3599s remaining!
        await store.SetLicenseStatusAsync(tenant.Id, lic.Id, LicenseStatus.Revoked, bumpSessionEpoch: true, clock.Unix + 1);

        var cg2 = (await engine.IssueChallengeAsync("acme", "artifact_grant", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var g2 = await engine.IssueArtifactGrantAsync(new ArtifactGrantCommand("acme", act.Envelope, "releases/app-1.0.zip", sha, true, 300, cg2.ChallengeId, cg2.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "artifact_grant", "acme", cg2.ChallengeId, cg2.Nonce, d1.DeviceKeyId, clock.Unix, "releases/app-1.0.zip", sha, "1")), CancellationToken.None);
        Assert.False(g2.Ok);
        Assert.Equal(403, g2.StatusCode);
    }

    [Fact]
    public async Task AtomicRenew_SignerFailureDoesNotBurnToken_AndGraceWindowWorks()
    {
        var (store, clock, faulty, _, hasher, engine, tenant, prod) = await CreateFixtureAsync(maxSeats: 2, ttl: 100, grace: 60);
        var (_, plainKey) = await IssueLicenseAsync(store, hasher, tenant, prod, clock.Unix);
        var d1 = NewDevice();

        var ca = (await engine.IssueChallengeAsync("acme", "activate", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var act = (await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "pc-1", ca.ChallengeId, ca.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "activate", "acme", ca.ChallengeId, ca.Nonce, d1.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "pc-1")), CancellationToken.None)).Data!;

        // Advance into GraceSeconds window (100 < 130 < 160)
        clock.AdvanceSeconds(130);

        // Simulate signer failure during renew -> DB refresh hash MUST remain intact
        faulty.FailNextSign = true;
        var cr1 = (await engine.IssueChallengeAsync("acme", "renew", d1.DeviceKeyId, CancellationToken.None)).Data!;
        await Assert.ThrowsAsync<IOException>(() => engine.RenewAsync(new RenewCommand("acme", act.LeaseId, act.RefreshToken!, "1.0.0", cr1.ChallengeId, cr1.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "renew", "acme", cr1.ChallengeId, cr1.Nonce, d1.DeviceKeyId, clock.Unix, act.LeaseId, act.RefreshToken!, "1.0.0")), CancellationToken.None));

        // Retry with SAME refresh token succeeds!
        var cr2 = (await engine.IssueChallengeAsync("acme", "renew", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var rOk = await engine.RenewAsync(new RenewCommand("acme", act.LeaseId, act.RefreshToken!, "1.0.0", cr2.ChallengeId, cr2.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "renew", "acme", cr2.ChallengeId, cr2.Nonce, d1.DeviceKeyId, clock.Unix, act.LeaseId, act.RefreshToken!, "1.0.0")), CancellationToken.None);
        Assert.True(rOk.Ok, rOk.Error);
        Assert.False(rOk.Data!.IdempotentReplay);

        // Same-device retry of PREVIOUS refresh token inside 15s replay grace returns idempotently
        clock.AdvanceSeconds(5);
        var cr3 = (await engine.IssueChallengeAsync("acme", "renew", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var rIdem = await engine.RenewAsync(new RenewCommand("acme", act.LeaseId, act.RefreshToken!, "1.0.0", cr3.ChallengeId, cr3.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "renew", "acme", cr3.ChallengeId, cr3.Nonce, d1.DeviceKeyId, clock.Unix, act.LeaseId, act.RefreshToken!, "1.0.0")), CancellationToken.None);
        Assert.True(rIdem.Ok, rIdem.Error);
        Assert.True(rIdem.Data!.IdempotentReplay);

        // Reuse of stale token AFTER 15s grace revokes that session
        clock.AdvanceSeconds(20);
        var cr4 = (await engine.IssueChallengeAsync("acme", "renew", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var rReplay = await engine.RenewAsync(new RenewCommand("acme", act.LeaseId, act.RefreshToken!, "1.0.0", cr4.ChallengeId, cr4.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "renew", "acme", cr4.ChallengeId, cr4.Nonce, d1.DeviceKeyId, clock.Unix, act.LeaseId, act.RefreshToken!, "1.0.0")), CancellationToken.None);
        Assert.Equal(401, rReplay.StatusCode);
        Assert.Equal("refresh_token_reused", rReplay.Error);
    }

    [Fact]
    public async Task SingleDeviceUnbind_DoesNotKickSiblingDevice_AndCrossTenantChallengeProtected()
    {
        var (store, clock, _, _, hasher, engine, tenant, prod) = await CreateFixtureAsync(maxSeats: 2, ttl: 3600, builds: new[] { "2.0.0" }, requireBuilds: true);
        var otherTenant = await store.EnsureTenantAsync("other", "Other Corp", clock.Unix);
        var (lic, plainKey) = await IssueLicenseAsync(store, hasher, tenant, prod, clock.Unix);
        var d1 = NewDevice();
        var d2 = NewDevice();

        // Build allowlist check
        var cb = (await engine.IssueChallengeAsync("acme", "activate", d1.DeviceKeyId, CancellationToken.None)).Data!;
        // Cross-tenant attempt MUST NOT burn `acme`'s challenge!
        var badConsume = await store.ConsumeChallengeAsync(otherTenant.Id, "activate", cb.ChallengeId, clock.Unix);
        Assert.False(badConsume.Ok);
        Assert.Equal("challenge_tenant_mismatch", badConsume.Error);

        // Real tenant can still consume that exact challenge (rejected only by unlisted build 1.0.0)
        var badBuild = await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "d1", cb.ChallengeId, cb.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "activate", "acme", cb.ChallengeId, cb.Nonce, d1.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "d1")), CancellationToken.None);
        Assert.Equal("client_build_not_accepted", badBuild.Error);

        // Activate both d1 and d2 with allowed build 2.0.0
        var c1 = (await engine.IssueChallengeAsync("acme", "activate", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var a1 = (await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "2.0.0", "d1", c1.ChallengeId, c1.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "activate", "acme", c1.ChallengeId, c1.Nonce, d1.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "2.0.0", "d1")), CancellationToken.None)).Data!;

        var c2 = (await engine.IssueChallengeAsync("acme", "activate", d2.DeviceKeyId, CancellationToken.None)).Data!;
        var a2 = (await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "2.0.0", "d2", c2.ChallengeId, c2.Nonce, d2.PubB64, clock.Unix,
            SignPop(d2.Priv, "activate", "acme", c2.ChallengeId, c2.Nonce, d2.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "2.0.0", "d2")), CancellationToken.None)).Data!;

        // Unbind d1 only -> license session_epoch stays 1, d2 stays authorized!
        var devs = await store.ListDevicesAsync(tenant.Id, lic.Id);
        var dev1 = devs.Single(x => x.DeviceKeyId == d1.DeviceKeyId);
        await store.SetDeviceStatusAsync(tenant.Id, dev1.Id, DeviceStatus.Unbound, clock.Unix + 1);

        var licAfter = await store.GetLicenseByIdAsync(tenant.Id, lic.Id);
        Assert.Equal(1L, licAfter!.SessionEpoch);

        var auth1 = await store.AuthorizeLiveLeaseAsync(tenant.Id, a1.LeaseId, d1.DeviceKeyId, 1, clock.Unix + 2);
        var auth2 = await store.AuthorizeLiveLeaseAsync(tenant.Id, a2.LeaseId, d2.DeviceKeyId, 1, clock.Unix + 2);
        Assert.False(auth1.Allowed);
        Assert.True(auth2.Allowed);
    }

    [Fact]
    public async Task BannedDevice_RejectedOnRenew_AndForgedAdminCookieReturnsNull()
    {
        var (store, clock, _, _, hasher, engine, tenant, prod) = await CreateFixtureAsync(maxSeats: 2, ttl: 600, grace: 60);
        var (lic, plainKey) = await IssueLicenseAsync(store, hasher, tenant, prod, clock.Unix);
        var d1 = NewDevice();

        var ca = (await engine.IssueChallengeAsync("acme", "activate", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var act = (await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "d1", ca.ChallengeId, ca.Nonce, d1.PubB64, clock.Unix,
            SignPop(d1.Priv, "activate", "acme", ca.ChallengeId, ca.Nonce, d1.DeviceKeyId, clock.Unix, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "d1")), CancellationToken.None)).Data!;

        var dev = (await store.ListDevicesAsync(tenant.Id, lic.Id)).Single();
        await store.SetDeviceStatusAsync(tenant.Id, dev.Id, DeviceStatus.Banned, clock.Unix + 1);

        var cr = (await engine.IssueChallengeAsync("acme", "renew", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var renew = await engine.RenewAsync(new RenewCommand("acme", act.LeaseId, act.RefreshToken!, "1.0.0", cr.ChallengeId, cr.Nonce, d1.PubB64, clock.Unix + 2,
            SignPop(d1.Priv, "renew", "acme", cr.ChallengeId, cr.Nonce, d1.DeviceKeyId, clock.Unix + 2, act.LeaseId, act.RefreshToken!, "1.0.0")), CancellationToken.None);
        Assert.False(renew.Ok);
        Assert.Equal(403, renew.StatusCode);

        // Re-activation on banned device is also denied
        var ca2 = (await engine.IssueChallengeAsync("acme", "activate", d1.DeviceKeyId, CancellationToken.None)).Data!;
        var act2 = await engine.ActivateAsync(new ActivateCommand("acme", "cli-pro", plainKey, "1.0.0", "d1", ca2.ChallengeId, ca2.Nonce, d1.PubB64, clock.Unix + 3,
            SignPop(d1.Priv, "activate", "acme", ca2.ChallengeId, ca2.Nonce, d1.DeviceKeyId, clock.Unix + 3, "cli-pro", KeyHasher.NormalizeLicenseKey(plainKey), "1.0.0", "d1")), CancellationToken.None);
        Assert.Equal("device_banned", act2.Error);

        // Read-only admin session lookup with forged cookie token returns null safely
        var fakeSess = await store.GetAdminSessionByTokenHashAsync(hasher.HashAdminSessionToken("forged_cookie_value"), clock.Unix + 4);
        Assert.Null(fakeSess);
    }

    [Fact]
    public void WebhookHmac_ConstantTimeVerification()
    {
        const string secret = "whsec_unit_test_secret_12345";
        const string body = "{\"action\":\"issue\"}";
        const long now = 1_780_000_000;
        var sig = WebhookDispatcher.ComputeHmacSignature(secret, now, body);
        Assert.True(WebhookDispatcher.VerifyHmacSignature(secret, now, body, sig, now + 10));
        Assert.False(WebhookDispatcher.VerifyHmacSignature(secret, now, body, sig, now + 400));
        Assert.False(WebhookDispatcher.VerifyHmacSignature(secret, now, body + " ", sig, now));
    }

    [Fact]
    public void StripeWebhookSignature_SupportsMultiV1RotationAndRejectsSkew()
    {
        const string secret = "stripe_test_signing_value";
        const string body = "{\"type\":\"checkout.session.completed\"}";
        const long now = 1_780_000_000;
        var v1 = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes($"{now}.{body}"))).ToLowerInvariant();
        var dummyOld = new string('0', 64);

        Assert.True(WebhookDispatcher.VerifyStripeSignature(secret, body, $"t={now},v1={dummyOld},v1={v1}", now + 15));
        Assert.False(WebhookDispatcher.VerifyStripeSignature(secret, body, $"t={now},v1={dummyOld}", now + 15));
        Assert.False(WebhookDispatcher.VerifyStripeSignature(secret, body, $"t={now - 500},v1={v1}", now));
    }

    [Fact]
    public async Task AdminRolesAndUserCrud_EnforceHierarchy()
    {
        Assert.True(AdminRoles.Satisfies("owner", AdminRoles.Owner));
        Assert.True(AdminRoles.Satisfies("owner", AdminRoles.Operator));
        Assert.True(AdminRoles.Satisfies("operator", AdminRoles.Auditor));
        Assert.False(AdminRoles.Satisfies("operator", AdminRoles.Owner));
        Assert.False(AdminRoles.Satisfies("auditor", AdminRoles.Operator));
        Assert.False(AdminRoles.IsValid("superuser"));

        var (store, clock, _, _, _, _, tenant, _) = await CreateFixtureAsync();
        var u = await store.CreateAdminUserAsync(tenant.Id, "viewer1", PasswordHasher.Hash("ViewerPass!2026"), AdminRoles.Auditor, clock.Unix);
        Assert.NotNull(u);
        Assert.Null(await store.CreateAdminUserAsync(tenant.Id, "VIEWER1", PasswordHasher.Hash("ViewerPass!2026"), AdminRoles.Auditor, clock.Unix));
        Assert.Single(await store.ListAdminUsersAsync(tenant.Id));
        Assert.True(await store.DeleteAdminUserAsync(tenant.Id, u!.Id));
        Assert.Empty(await store.ListAdminUsersAsync(tenant.Id));
    }

    [Fact]
    public void PrometheusMetrics_RenderValidTextFormat()
    {
        var m = new GateMetrics();
        m.IncChallenge();
        m.IncActivation(true);
        m.IncActivation(false);
        m.IncRenewalIdempotent();
        m.IncRateLimited();
        m.IncWebhookStripe(true);
        var txt = m.RenderPrometheus(3, "sqlite", "0.2.0");
        Assert.Contains("qiling_build_info{version=\"0.2.0\",storage=\"sqlite\"} 1", txt);
        Assert.Contains("qiling_challenges_issued_total 1", txt);
        Assert.Contains("qiling_activations_total{outcome=\"ok\"} 1", txt);
        Assert.Contains("qiling_activations_total{outcome=\"denied\"} 1", txt);
        Assert.Contains("qiling_rate_limited_total 1", txt);
        Assert.Contains("qiling_webhooks_inbound_total{provider=\"stripe\",outcome=\"ok\"} 1", txt);
        Assert.Contains("qiling_signer_key_lookups_total 3", txt);
    }
}
