using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace QilingGate.Domain;

/// <summary>
/// Tamper-evident hash chain where every field is normalized BEFORE hashing AND persisted verbatim.
/// Fixes legacy mismatch where AuditChain hashed normalized values but stored unnormalized columns.
/// </summary>
public static class AuditChain
{
    public static readonly string GenesisHashHex = new('0', 64);

    public static AuditEntry CreateNormalized(
        long sequence,
        string tenantId,
        string actorKind,
        string actorId,
        string action,
        string targetType,
        string targetId,
        string? detailJson,
        long occurredAtUnix,
        string prevHashHex)
    {
        var nTenant = NormalizeToken(tenantId);
        var nActorKind = NormalizeToken(actorKind);
        var nActorId = NormalizeId(actorId);
        var nAction = NormalizeToken(action);
        var nTargetType = NormalizeToken(targetType);
        var nTargetId = NormalizeId(targetId);
        var nDetail = NormalizeJson(detailJson);
        var nPrev = string.IsNullOrWhiteSpace(prevHashHex)
            ? GenesisHashHex
            : prevHashHex.Trim().ToLowerInvariant();

        var hash = ComputeHash(sequence, nTenant, nActorKind, nActorId, nAction, nTargetType, nTargetId, nDetail, occurredAtUnix, nPrev);
        return new AuditEntry(
            sequence,
            nTenant,
            nActorKind,
            nActorId,
            nAction,
            nTargetType,
            nTargetId,
            nDetail,
            occurredAtUnix,
            nPrev,
            hash);
    }

    public static (bool Valid, long? FirstInvalidSequence, string? Reason) Verify(IReadOnlyList<AuditEntry> orderedEntries)
    {
        var expectedPrev = GenesisHashHex;
        long expectedSeq = 1;

        foreach (var e in orderedEntries)
        {
            if (e.Sequence != expectedSeq)
                return (false, e.Sequence, $"sequence_gap: expected {expectedSeq}, got {e.Sequence}");

            if (!ConstantTime.EqualsHex(e.PrevHashHex, expectedPrev))
                return (false, e.Sequence, "prev_hash_mismatch");

            var recomputed = ComputeHash(
                e.Sequence,
                e.TenantId,
                e.ActorKind,
                e.ActorId,
                e.Action,
                e.TargetType,
                e.TargetId,
                e.DetailJson,
                e.OccurredAtUnix,
                e.PrevHashHex);

            if (!ConstantTime.EqualsHex(e.EntryHashHex, recomputed))
                return (false, e.Sequence, "entry_hash_mismatch");

            expectedPrev = e.EntryHashHex.ToLowerInvariant();
            expectedSeq++;
        }

        return (true, null, null);
    }

    private static string ComputeHash(
        long sequence,
        string tenantId,
        string actorKind,
        string actorId,
        string action,
        string targetType,
        string targetId,
        string detailJson,
        long occurredAtUnix,
        string prevHashHex)
    {
        var framed = CanonicalRequest.Encode(
            "qg-audit-v2",
            sequence.ToString(CultureInfo.InvariantCulture),
            tenantId,
            actorKind,
            actorId,
            action,
            targetType,
            targetId,
            detailJson,
            occurredAtUnix.ToString(CultureInfo.InvariantCulture),
            prevHashHex);
        return Convert.ToHexString(SHA256.HashData(framed)).ToLowerInvariant();
    }

    private static string NormalizeToken(string value) =>
        (value ?? string.Empty).Trim().ToLowerInvariant();

    private static string NormalizeId(string value) =>
        (value ?? string.Empty).Trim();

    private static string NormalizeJson(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return "{}";
        try
        {
            using var doc = JsonDocument.Parse(raw);
            return WriteSortedCompact(doc.RootElement);
        }
        catch (JsonException)
        {
            return JsonSerializer.Serialize(new { raw = raw.Trim() });
        }
    }

    private static string WriteSortedCompact(JsonElement el)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            WriteElement(writer, el);
        }
        return System.Text.Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteElement(Utf8JsonWriter writer, JsonElement el)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in el.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(prop.Name);
                    WriteElement(writer, prop.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in el.EnumerateArray())
                    WriteElement(writer, item);
                writer.WriteEndArray();
                break;
            default:
                el.WriteTo(writer);
                break;
        }
    }
}
