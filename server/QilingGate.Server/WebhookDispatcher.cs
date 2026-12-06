using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using QilingGate.Domain;
using QilingGate.Storage;

namespace QilingGate.Server;

public sealed class WebhookDispatcher
{
    private readonly IGateStore _store;
    private readonly HttpClient _http;
    private readonly TimeProvider _clock;

    public WebhookDispatcher(IGateStore store, HttpClient http, TimeProvider? clock = null)
    {
        _store = store;
        _http = http;
        _http.Timeout = TimeSpan.FromSeconds(8);
        _clock = clock ?? TimeProvider.System;
    }

    public static string ComputeHmacSignature(string secret, long timestampUnix, string payloadJson)
    {
        var key = Encoding.UTF8.GetBytes(secret);
        var msg = Encoding.UTF8.GetBytes($"{timestampUnix}.{payloadJson}");
        return "sha256=" + Convert.ToHexString(HMACSHA256.HashData(key, msg)).ToLowerInvariant();
    }

    public static bool VerifyHmacSignature(string secret, long timestampUnix, string payloadJson, string? headerSignature, long serverNowUnix, int maxSkewSeconds = 300)
    {
        if (string.IsNullOrWhiteSpace(secret) || string.IsNullOrWhiteSpace(headerSignature))
            return false;
        if (Math.Abs(serverNowUnix - timestampUnix) > maxSkewSeconds)
            return false;
        var expected = ComputeHmacSignature(secret, timestampUnix, payloadJson);
        return ConstantTime.EqualsUtf8(expected, headerSignature.Trim().ToLowerInvariant());
    }

    /// <summary>
    /// Verifies Stripe's `Stripe-Signature: t=&lt;unix&gt;,v1=&lt;hex&gt;[,v1=&lt;hex2&gt;]` header in constant time.
    /// Supports multiple v1 entries during Stripe webhook secret rotation.
    /// </summary>
    public static bool VerifyStripeSignature(string secret, string payloadJson, string? stripeSigHeader, long serverNowUnix, int maxSkewSeconds = 300)
    {
        if (string.IsNullOrWhiteSpace(secret) || string.IsNullOrWhiteSpace(stripeSigHeader))
            return false;

        long? ts = null;
        var v1Sigs = new List<string>();
        foreach (var part in stripeSigHeader.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var idx = part.IndexOf('=');
            if (idx <= 0 || idx == part.Length - 1) continue;
            var k = part[..idx].Trim();
            var v = part[(idx + 1)..].Trim();
            if (k == "t" && long.TryParse(v, out var parsed)) ts = parsed;
            else if (k == "v1" && v.Length == 64) v1Sigs.Add(v.ToLowerInvariant());
        }

        if (!ts.HasValue || v1Sigs.Count == 0 || Math.Abs(serverNowUnix - ts.Value) > maxSkewSeconds)
            return false;

        var key = Encoding.UTF8.GetBytes(secret);
        var msg = Encoding.UTF8.GetBytes($"{ts.Value}.{payloadJson}");
        var expectedHex = Convert.ToHexString(HMACSHA256.HashData(key, msg)).ToLowerInvariant();
        var matched = false;
        foreach (var candidate in v1Sigs)
        {
            if (ConstantTime.EqualsUtf8(expectedHex, candidate))
                matched = true;
        }
        return matched;
    }

    public async Task DispatchAsync(string tenantId, string eventType, object data, CancellationToken ct = default)
    {
        var hooks = await _store.ListWebhooksAsync(tenantId, ct);
        if (hooks.Count == 0) return;

        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        var envelope = JsonSerializer.Serialize(new
        {
            id = RelationalGateStore.NewId("evt"),
            type = eventType,
            tenant_id = tenantId,
            occurred_at_unix = now,
            data,
        });

        foreach (var hook in hooks)
        {
            if (!hook.Enabled) continue;
            if (!hook.Events.Contains("*", StringComparer.Ordinal) && !hook.Events.Contains(eventType, StringComparer.OrdinalIgnoreCase))
                continue;

            int status = 0;
            bool ok = false;
            string? err = null;
            try
            {
                if (!Uri.TryCreate(hook.Url, UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
                {
                    err = "invalid_webhook_url_scheme";
                }
                else
                {
                    using var req = new HttpRequestMessage(HttpMethod.Post, uri);
                    req.Content = new StringContent(envelope, Encoding.UTF8, "application/json");
                    req.Headers.Add("X-QG-Event", eventType);
                    req.Headers.Add("X-QG-Timestamp", now.ToString());
                    req.Headers.Add("X-QG-Signature", ComputeHmacSignature(hook.SigningSecret, now, envelope));
                    using var res = await _http.SendAsync(req, ct);
                    status = (int)res.StatusCode;
                    ok = res.IsSuccessStatusCode;
                    if (!ok) err = $"http_{status}";
                }
            }
            catch (Exception ex)
            {
                err = ex.GetType().Name + ": " + ex.Message;
            }

            await _store.RecordWebhookDeliveryAsync(new WebhookDelivery(
                RelationalGateStore.NewId("whd"),
                tenantId,
                hook.Id,
                eventType,
                envelope,
                status,
                ok,
                err,
                now), CancellationToken.None);
        }
    }
}
