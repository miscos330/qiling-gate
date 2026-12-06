using System.Text;

namespace QilingGate.Server;

/// <summary>
/// Lock-free Prometheus v0.0.4 text metrics collector (zero external dependencies).
/// </summary>
public sealed class GateMetrics
{
    private long _challengesIssued;
    private long _activationsOk;
    private long _activationsDenied;
    private long _renewalsOk;
    private long _renewalsIdempotent;
    private long _renewalsReplay;
    private long _renewalsDenied;
    private long _deactivationsOk;
    private long _liveAuthDenials;
    private long _rateLimited;
    private long _webhookGenericOk;
    private long _webhookGenericDenied;
    private long _webhookStripeOk;
    private long _webhookStripeDenied;

    public void IncChallenge() => Interlocked.Increment(ref _challengesIssued);
    public void IncActivation(bool ok) => Interlocked.Increment(ref ok ? ref _activationsOk : ref _activationsDenied);
    public void IncRenewalOk() => Interlocked.Increment(ref _renewalsOk);
    public void IncRenewalIdempotent() => Interlocked.Increment(ref _renewalsIdempotent);
    public void IncRenewalReplay() => Interlocked.Increment(ref _renewalsReplay);
    public void IncRenewalDenied() => Interlocked.Increment(ref _renewalsDenied);
    public void IncDeactivation() => Interlocked.Increment(ref _deactivationsOk);
    public void IncLiveAuthDenial() => Interlocked.Increment(ref _liveAuthDenials);
    public void IncRateLimited() => Interlocked.Increment(ref _rateLimited);
    public void IncWebhookGeneric(bool ok) => Interlocked.Increment(ref ok ? ref _webhookGenericOk : ref _webhookGenericDenied);
    public void IncWebhookStripe(bool ok) => Interlocked.Increment(ref ok ? ref _webhookStripeOk : ref _webhookStripeDenied);

    public string RenderPrometheus(long signerInnerKeyLookups, string storageProvider, string version)
    {
        var sb = new StringBuilder(1024);
        sb.Append("# HELP qiling_build_info QilingGate runtime build info.\n");
        sb.Append("# TYPE qiling_build_info gauge\n");
        sb.Append($"qiling_build_info{{version=\"{version}\",storage=\"{storageProvider}\"}} 1\n");

        sb.Append("# HELP qiling_challenges_issued_total Total PoP challenges issued.\n");
        sb.Append("# TYPE qiling_challenges_issued_total counter\n");
        sb.Append($"qiling_challenges_issued_total {Interlocked.Read(ref _challengesIssued)}\n");

        sb.Append("# HELP qiling_activations_total Lease activation outcomes.\n");
        sb.Append("# TYPE qiling_activations_total counter\n");
        sb.Append($"qiling_activations_total{{outcome=\"ok\"}} {Interlocked.Read(ref _activationsOk)}\n");
        sb.Append($"qiling_activations_total{{outcome=\"denied\"}} {Interlocked.Read(ref _activationsDenied)}\n");

        sb.Append("# HELP qiling_renewals_total Lease renewal outcomes.\n");
        sb.Append("# TYPE qiling_renewals_total counter\n");
        sb.Append($"qiling_renewals_total{{outcome=\"ok\"}} {Interlocked.Read(ref _renewalsOk)}\n");
        sb.Append($"qiling_renewals_total{{outcome=\"idempotent\"}} {Interlocked.Read(ref _renewalsIdempotent)}\n");
        sb.Append($"qiling_renewals_total{{outcome=\"replay\"}} {Interlocked.Read(ref _renewalsReplay)}\n");
        sb.Append($"qiling_renewals_total{{outcome=\"denied\"}} {Interlocked.Read(ref _renewalsDenied)}\n");

        sb.Append("# HELP qiling_deactivations_total Voluntary lease deactivations.\n");
        sb.Append("# TYPE qiling_deactivations_total counter\n");
        sb.Append($"qiling_deactivations_total {Interlocked.Read(ref _deactivationsOk)}\n");

        sb.Append("# HELP qiling_live_auth_denials_total Live DB lease-action authorization denials.\n");
        sb.Append("# TYPE qiling_live_auth_denials_total counter\n");
        sb.Append($"qiling_live_auth_denials_total {Interlocked.Read(ref _liveAuthDenials)}\n");

        sb.Append("# HELP qiling_rate_limited_total Requests rejected with HTTP 429.\n");
        sb.Append("# TYPE qiling_rate_limited_total counter\n");
        sb.Append($"qiling_rate_limited_total {Interlocked.Read(ref _rateLimited)}\n");

        sb.Append("# HELP qiling_webhooks_inbound_total Inbound commerce webhook requests.\n");
        sb.Append("# TYPE qiling_webhooks_inbound_total counter\n");
        sb.Append($"qiling_webhooks_inbound_total{{provider=\"generic\",outcome=\"ok\"}} {Interlocked.Read(ref _webhookGenericOk)}\n");
        sb.Append($"qiling_webhooks_inbound_total{{provider=\"generic\",outcome=\"denied\"}} {Interlocked.Read(ref _webhookGenericDenied)}\n");
        sb.Append($"qiling_webhooks_inbound_total{{provider=\"stripe\",outcome=\"ok\"}} {Interlocked.Read(ref _webhookStripeOk)}\n");
        sb.Append($"qiling_webhooks_inbound_total{{provider=\"stripe\",outcome=\"denied\"}} {Interlocked.Read(ref _webhookStripeDenied)}\n");

        sb.Append("# HELP qiling_signer_key_lookups_total Upstream signer public-key lookups after cache.\n");
        sb.Append("# TYPE qiling_signer_key_lookups_total counter\n");
        sb.Append($"qiling_signer_key_lookups_total {signerInnerKeyLookups}\n");
        return sb.ToString();
    }
}

public static class AdminRoles
{
    public const string Auditor = "auditor";
    public const string Operator = "operator";
    public const string Owner = "owner";

    public static bool IsValid(string? role) =>
        Normalize(role) is Auditor or Operator or Owner;

    public static string Normalize(string? role) =>
        (role ?? string.Empty).Trim().ToLowerInvariant();

    public static int Rank(string? role) => Normalize(role) switch
    {
        Owner => 3,
        Operator => 2,
        Auditor => 1,
        _ => 0,
    };

    public static bool Satisfies(string? actualRole, string requiredRole) =>
        Rank(actualRole) >= Rank(requiredRole) && Rank(requiredRole) > 0;
}
