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
