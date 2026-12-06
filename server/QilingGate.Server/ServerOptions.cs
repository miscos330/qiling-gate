using QilingGate.Domain;

namespace QilingGate.Server;

public sealed class ServerOptions
{
    public string ListenUrl { get; set; } = "http://127.0.0.1:8080";
    public string StorageProvider { get; set; } = "sqlite"; // sqlite | postgres
    public string SqlitePath { get; set; } = "data/qiling-gate.db";
    public string? PostgresConnectionString { get; set; }

    /// <summary>Explicitly prefixed pepper: base64:..., hex:..., or utf8:...</summary>
    public string PepperSpec { get; set; } = string.Empty;

    public string SignerProvider { get; set; } = "local"; // local | vault
    public string KeyringPath { get; set; } = "data/signing-keys.json";
    public string? VaultAddress { get; set; }
    public string? VaultToken { get; set; }
    public string VaultKeyName { get; set; } = "qiling-gate-ed25519";
    public string VaultMount { get; set; } = "transit";

    public string DefaultTenantSlug { get; set; } = "default";
    public string DefaultTenantName { get; set; } = "Default Workspace";
    public string? BootstrapAdminUser { get; set; } = "admin";
    public string? BootstrapAdminPassword { get; set; }

    public string? InboundProvisionWebhookSecret { get; set; }
    public string? StripeWebhookSecret { get; set; }
    public string? MetricsBearerToken { get; set; }
    public int RateLimitAuthPerMinute { get; set; } = 30;
    public int RateLimitPublicPerMinute { get; set; } = 180;

    public int NotBeforeLeewaySeconds { get; set; } = TimePolicy.DefaultNotBeforeLeewaySeconds;
    public int MaxClockSkewSeconds { get; set; } = TimePolicy.DefaultMaxClockSkewSeconds;
    public int ChallengeTtlSeconds { get; set; } = 120;
    public int RefreshReplayGraceSeconds { get; set; } = TimePolicy.DefaultRefreshReplayGraceSeconds;
    public int AdminSessionTtlSeconds { get; set; } = 28_800; // 8 hours
    public int AdminStepUpTtlSeconds { get; set; } = TimePolicy.DefaultStepUpTtlSeconds; // 10 min (clamped 1..30 min)
    public int SignerCacheTtlSeconds { get; set; } = 300;
    public int SignerNegativeCacheTtlSeconds { get; set; } = 60;
    public bool StrictEpochBumpOnRefreshReplay { get; set; } = false;
    public bool AllowInsecureCookies { get; set; } = true; // Set false behind TLS in production

    public static ServerOptions FromEnvironment()
    {
        var opt = new ServerOptions
        {
            ListenUrl = Env("QILING_LISTEN_URL") ?? "http://127.0.0.1:8080",
            StorageProvider = (Env("QILING_STORAGE") ?? "sqlite").ToLowerInvariant(),
            SqlitePath = Env("QILING_SQLITE_PATH") ?? "data/qiling-gate.db",
            PostgresConnectionString = Env("QILING_POSTGRES_DSN"),
            PepperSpec = Env("QILING_PEPPER") ?? string.Empty,
            SignerProvider = (Env("QILING_SIGNER") ?? "local").ToLowerInvariant(),
            KeyringPath = Env("QILING_KEYRING_PATH") ?? "data/signing-keys.json",
            VaultAddress = Env("QILING_VAULT_ADDR"),
            VaultToken = Env("QILING_VAULT_TOKEN"),
            VaultKeyName = Env("QILING_VAULT_KEY") ?? "qiling-gate-ed25519",
            VaultMount = Env("QILING_VAULT_MOUNT") ?? "transit",
            DefaultTenantSlug = Env("QILING_TENANT_SLUG") ?? "default",
            DefaultTenantName = Env("QILING_TENANT_NAME") ?? "Default Workspace",
            BootstrapAdminUser = Env("QILING_ADMIN_USER") ?? "admin",
            BootstrapAdminPassword = Env("QILING_ADMIN_PASSWORD"),
            InboundProvisionWebhookSecret = Env("QILING_PROVISION_WEBHOOK_SECRET"),
            StripeWebhookSecret = Env("QILING_STRIPE_WEBHOOK_SECRET"),
            MetricsBearerToken = Env("QILING_METRICS_TOKEN"),
            RateLimitAuthPerMinute = Math.Clamp(EnvInt("QILING_RATE_LIMIT_AUTH_PER_MIN", 30), 5, 10_000),
            RateLimitPublicPerMinute = Math.Clamp(EnvInt("QILING_RATE_LIMIT_PUBLIC_PER_MIN", 180), 10, 100_000),
            NotBeforeLeewaySeconds = EnvInt("QILING_NBF_LEEWAY_SECONDS", TimePolicy.DefaultNotBeforeLeewaySeconds),
            MaxClockSkewSeconds = EnvInt("QILING_MAX_CLOCK_SKEW_SECONDS", TimePolicy.DefaultMaxClockSkewSeconds),
            ChallengeTtlSeconds = Math.Clamp(EnvInt("QILING_CHALLENGE_TTL_SECONDS", 120), 30, 600),
            RefreshReplayGraceSeconds = Math.Clamp(EnvInt("QILING_REFRESH_REPLAY_GRACE_SECONDS", TimePolicy.DefaultRefreshReplayGraceSeconds), 0, 60),
            AdminSessionTtlSeconds = Math.Clamp(EnvInt("QILING_ADMIN_SESSION_TTL_SECONDS", 28_800), 300, 86_400),
            AdminStepUpTtlSeconds = TimePolicy.ClampStepUpTtl(EnvInt("QILING_ADMIN_STEPUP_TTL_SECONDS", TimePolicy.DefaultStepUpTtlSeconds)),
            StrictEpochBumpOnRefreshReplay = EnvBool("QILING_STRICT_EPOCH_BUMP_ON_REPLAY", false),
            AllowInsecureCookies = EnvBool("QILING_ALLOW_INSECURE_COOKIES", true),
        };
        return opt;
    }

    private static string? Env(string key)
    {
        var v = Environment.GetEnvironmentVariable(key);
        return string.IsNullOrWhiteSpace(v) ? null : v.Trim();
    }

    private static int EnvInt(string key, int fallback) =>
        int.TryParse(Env(key), out var n) ? n : fallback;

    private static bool EnvBool(string key, bool fallback) =>
        bool.TryParse(Env(key), out var b) ? b : fallback;
}
