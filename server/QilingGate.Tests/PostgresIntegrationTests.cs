using System.Security.Cryptography;
using QilingGate.Domain;
using QilingGate.Server;
using QilingGate.Signing;
using QilingGate.Storage;
using Xunit;

namespace QilingGate.Tests;

/// <summary>
/// Real PostgreSQL 17 integration test suite. Automatically executes in CI when
/// `QILING_TEST_POSTGRES_DSN` is set, and skips cleanly on offline developer machines.
/// </summary>
public sealed class PostgresIntegrationTests
{
    private static string? GetDsn() => Environment.GetEnvironmentVariable("QILING_TEST_POSTGRES_DSN");

    [Fact]
    public async Task FullLifecycle_Concurrency_Revocation_Unbind_Audit_OnRealPostgres()
    {
        var dsn = GetDsn();
        Assert.SkipWhen(string.IsNullOrWhiteSpace(dsn), "QILING_TEST_POSTGRES_DSN not configured.");

        var clock = new MutableClock(1_790_000_000);
        await using var store = new PostgresGateStore(dsn!);
        await store.InitializeAsync();

        var pepper = "base64:" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var hasher = KeyHasher.FromConfig(pepper);
        var local = new LocalEd25519Signer(null, null, clock);
        var faulty = new FaultySignerWrapper(local);
        var cached = new CachedSignerAdapter(faulty, TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(60), 128, clock);
        var opts = new ServerOptions { PepperSpec = pepper, NotBeforeLeewaySeconds = 5, MaxClockSkewSeconds = 60, RefreshReplayGraceSeconds = 15 };
        var engine = new LicensingEngine(store, cached, hasher, opts, clock);

        var slug = "pg_" + Guid.NewGuid().ToString("N")[..8];
        var tenant = await store.EnsureTenantAsync(slug, "PG Integration Tenant", clock.Unix);
        var prod = await store.CreateProductAsync(new Product(
            RelationalGateStore.NewId("prd"), tenant.Id, "pg-app", "PG App",
            2, 300, 90, new[] { "2.0.0" }, true, clock.Unix, clock.Unix));

        // RBAC admin users round-trip on Postgres
        var op = await store.CreateAdminUserAsync(tenant.Id, $"op_{slug}", PasswordHasher.Hash("OperatorPass!123"), AdminRoles.Operator, clock.Unix);
        Assert.NotNull(op);
        Assert.Null(await store.CreateAdminUserAsync(tenant.Id, $"op_{slug}", PasswordHasher.Hash("OperatorPass!123"), AdminRoles.Operator, clock.Unix));
        var admins = await store.ListAdminUsersAsync(tenant.Id);
        Assert.Contains(admins, a => a.Id == op!.Id && a.Role == AdminRoles.Operator);
        Assert.True(await store.DeleteAdminUserAsync(tenant.Id, op!.Id));

        // Issue two distinct licenses under the SAME product and activate concurrently (proves no global product row deadlock)
        var (plainA, prefA) = KeyHasher.GenerateLicenseKey("PG");
        var (plainB, prefB) = KeyHasher.GenerateLicenseKey("PG");
        var licA = await store.CreateLicenseAsync(new License(RelationalGateStore.NewId("lic"), tenant.Id, prod.Id, hasher.HashLicenseKey(plainA), prefA, "a", LicenseStatus.Active, 2, 300, 90, 1, null, "{}", clock.Unix, clock.Unix));
        var licB = await store.CreateLicenseAsync(new License(RelationalGateStore.NewId("lic"), tenant.Id, prod.Id, hasher.HashLicenseKey(plainB), prefB, "b", LicenseStatus.Active, 1, 300, 90, 1, null, "{}", clock.Unix, clock.Unix));

        static (byte[] Priv, string PubB64, string Dk) MkDev()
        {
            var (priv, pub) = Ed25519Crypto.GenerateKeyPair();
            return (priv, Base64Url.Encode(pub), Ed25519Crypto.ComputeDeviceKeyId(pub));
        }
        static string Pop(byte[] priv, string purpose, string t, string cid, string nonce, string dk, long ts, params string[] fields)
        {
            var d = CanonicalRequest.Sha256Hex(CanonicalRequest.Encode(fields));
            return Base64Url.Encode(Ed25519Crypto.Sign(priv, CanonicalRequest.BuildDeviceProofMessage(purpose, t, cid, nonce, dk, ts, d)));
        }

        async Task<LeaseResponseDto> Activate(string key, (byte[] Priv, string PubB64, string Dk) dev)
        {
            var ch = (await engine.IssueChallengeAsync(slug, "activate", dev.Dk, CancellationToken.None)).Data!;
            var res = await engine.ActivateAsync(new ActivateCommand(slug, "pg-app", key, "2.0.0", "pg-host", ch.ChallengeId, ch.Nonce, dev.PubB64, clock.Unix,
                Pop(dev.Priv, "activate", slug, ch.ChallengeId, ch.Nonce, dev.Dk, clock.Unix, "pg-app", KeyHasher.NormalizeLicenseKey(key), "2.0.0", "pg-host")), CancellationToken.None);
            Assert.True(res.Ok, res.Error);
            return res.Data!;
        }

        var d1 = MkDev();
        var d2 = MkDev();
        var d3 = MkDev();
        var tasks = new[] { Activate(plainA, d1), Activate(plainA, d2), Activate(plainB, d3) };
        var leases = await Task.WhenAll(tasks);

        // Single-device unbind on d1 preserves d2's live authorization and license epoch
        var devs = await store.ListDevicesAsync(tenant.Id, licA.Id);
        await store.SetDeviceStatusAsync(tenant.Id, devs.Single(x => x.DeviceKeyId == d1.Dk).Id, DeviceStatus.Unbound, clock.Unix + 1);
        Assert.Equal(1L, (await store.GetLicenseByIdAsync(tenant.Id, licA.Id))!.SessionEpoch);
        Assert.False((await store.AuthorizeLiveLeaseAsync(tenant.Id, leases[0].LeaseId, d1.Dk, 1, clock.Unix + 2)).Allowed);
        Assert.True((await store.AuthorizeLiveLeaseAsync(tenant.Id, leases[1].LeaseId, d2.Dk, 1, clock.Unix + 2)).Allowed);

        // Revoking licB blocks live artifact grant immediately inside TTL
        await store.SetLicenseStatusAsync(tenant.Id, licB.Id, LicenseStatus.Revoked, true, clock.Unix + 3);
        var sha = new string('b', 64);
        var cg = (await engine.IssueChallengeAsync(slug, "artifact_grant", d3.Dk, CancellationToken.None)).Data!;
        var denied = await engine.IssueArtifactGrantAsync(new ArtifactGrantCommand(slug, leases[2].Envelope, "app.zip", sha, true, 120, cg.ChallengeId, cg.Nonce, d3.PubB64, clock.Unix + 4,
            Pop(d3.Priv, "artifact_grant", slug, cg.ChallengeId, cg.Nonce, d3.Dk, clock.Unix + 4, "app.zip", sha, "1")), CancellationToken.None);
        Assert.Equal(403, denied.StatusCode);

        // Audit chain on Postgres verifies cleanly
        var audit = await store.ListAuditEntriesAsync(tenant.Id, 500, ascending: true);
        var check = AuditChain.Verify(audit);
        Assert.True(check.Valid, check.Reason);
    }
}
