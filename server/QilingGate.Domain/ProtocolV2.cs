using System.Security.Cryptography;
using System.Text;

namespace QilingGate.Domain;

/// <summary>
/// Unified time and boundary rules shared by Server, Edge, and SDKs.
/// Fixes: missing -5s not_before leeway, edge nbf skew 403s, dead GraceSeconds, and <= vs >= expiry drift.
/// </summary>
public static class TimePolicy
{
    public const int DefaultNotBeforeLeewaySeconds = 5;
    public const int DefaultMaxClockSkewSeconds = 60;
    public const int DefaultRefreshReplayGraceSeconds = 15;
    public const int MinStepUpTtlSeconds = 60;
    public const int DefaultStepUpTtlSeconds = 600;
    public const int MaxStepUpTtlSeconds = 1800;

    /// <summary>Canonical expiry boundary: expired when expiresAtUnix &lt;= nowUnix.</summary>
    public static bool IsExpired(long expiresAtUnix, long nowUnix) => expiresAtUnix <= nowUnix;

    public static long IssueNotBefore(long issuedAtUnix, int leewaySeconds = DefaultNotBeforeLeewaySeconds)
    {
        if (leewaySeconds < 0 || leewaySeconds > 300)
            throw new ArgumentOutOfRangeException(nameof(leewaySeconds));
        return issuedAtUnix - leewaySeconds;
    }

    public static bool IsActiveWindow(
        long notBeforeUnix,
        long expiresAtUnix,
        long nowUnix,
        int maxClockSkewSeconds = DefaultMaxClockSkewSeconds)
    {
        if (maxClockSkewSeconds < 0 || maxClockSkewSeconds > 600)
            throw new ArgumentOutOfRangeException(nameof(maxClockSkewSeconds));
        return notBeforeUnix <= nowUnix + maxClockSkewSeconds
            && !IsExpired(expiresAtUnix + maxClockSkewSeconds, nowUnix);
    }

    /// <summary>Strict DB-side active check without skew extension when comparing server-issued timestamps.</summary>
    public static bool IsWithinRenewalGrace(long expiresAtUnix, int graceSeconds, long nowUnix)
    {
        var effectiveGrace = Math.Max(0, graceSeconds);
        return !IsExpired(checked(expiresAtUnix + effectiveGrace), nowUnix);
    }

    public static bool IsClientTimestampAcceptable(long clientTimestampUnix, long serverNowUnix, int maxSkewSeconds = DefaultMaxClockSkewSeconds)
    {
        return Math.Abs(serverNowUnix - clientTimestampUnix) <= maxSkewSeconds;
    }

    public static int ClampStepUpTtl(int requestedSeconds) =>
        Math.Clamp(requestedSeconds, MinStepUpTtlSeconds, MaxStepUpTtlSeconds);
}

/// <summary>
/// Unambiguous length-prefixed canonical request encoding: each field is "<utf8ByteLen>:<utf8Bytes>\n".
/// Prevents newline/delimiter smuggling between adjacent fields.
/// </summary>
public static class CanonicalRequest
{
    public static byte[] Encode(params string?[] fields)
    {
        using var ms = new MemoryStream(256);
        foreach (var field in fields)
        {
            var value = field ?? string.Empty;
            var payload = Encoding.UTF8.GetBytes(value);
            var header = Encoding.ASCII.GetBytes($"{payload.Length}:");
            ms.Write(header);
            ms.Write(payload);
            ms.WriteByte((byte)'\n');
        }
        return ms.ToArray();
    }

    public static byte[] BuildDeviceProofMessage(
        string purpose,
        string tenantSlug,
        string challengeId,
        string nonceBase64Url,
        string deviceKeyId,
        long timestampUnix,
        string bodySha256Hex)
    {
        return Encode(
            "qg-pop-v2",
            purpose,
            tenantSlug.ToLowerInvariant(),
            challengeId,
            nonceBase64Url,
            deviceKeyId,
            timestampUnix.ToString(System.Globalization.CultureInfo.InvariantCulture),
            bodySha256Hex.ToLowerInvariant());
    }

    public static string Sha256Hex(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
}

/// <summary>
/// Balanced shard routing using SHA-256(tokenId) instead of tokenId prefix slice (fixes "ag" single-shard hotspot).
/// </summary>
public static class TokenSharding
{
    public static string ComputeShardHex(string tokenId)
    {
        if (string.IsNullOrWhiteSpace(tokenId))
            throw new ArgumentException("Token ID cannot be empty.", nameof(tokenId));
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(tokenId));
        return Convert.ToHexString(digest.AsSpan(0, 1)).ToLowerInvariant();
    }
}

/// <summary>
/// Real Ed25519 Proof-of-Possession verifier with mandatory caller-supplied expected challenge &amp; nonce.
/// Replaces legacy fake attestation tokens and self-referential nonce overloads.
/// </summary>
public static class ProofOfPossession
{
    public sealed record Request(
        string Purpose,
        string TenantSlug,
        string ChallengeId,
        string NonceBase64Url,
        string DevicePublicKeyBase64Url,
        long TimestampUnix,
        string BodySha256Hex,
        string SignatureBase64Url);

    public sealed record VerificationResult(bool Ok, string? DeviceKeyId, string? Error);

    public static VerificationResult Verify(
        Request proof,
        string expectedPurpose,
        string expectedChallengeId,
        string expectedNonceBase64Url,
        long serverNowUnix,
        int maxClockSkewSeconds = TimePolicy.DefaultMaxClockSkewSeconds)
    {
        if (string.IsNullOrWhiteSpace(expectedChallengeId) || string.IsNullOrWhiteSpace(expectedNonceBase64Url))
            return new(false, null, "server_expected_challenge_missing");

        if (!ConstantTime.EqualsUtf8(proof.Purpose, expectedPurpose))
            return new(false, null, "purpose_mismatch");

        if (!ConstantTime.EqualsUtf8(proof.ChallengeId, expectedChallengeId))
            return new(false, null, "challenge_id_mismatch");

        if (!ConstantTime.EqualsUtf8(proof.NonceBase64Url, expectedNonceBase64Url))
            return new(false, null, "nonce_mismatch");

        if (!TimePolicy.IsClientTimestampAcceptable(proof.TimestampUnix, serverNowUnix, maxClockSkewSeconds))
            return new(false, null, "timestamp_out_of_skew_window");

        if (!Base64Url.TryDecode(proof.DevicePublicKeyBase64Url, out var pubBytes) || pubBytes.Length != Ed25519Crypto.PublicKeySize)
            return new(false, null, "invalid_device_public_key");

        if (!Base64Url.TryDecode(proof.SignatureBase64Url, out var sigBytes) || sigBytes.Length != Ed25519Crypto.SignatureSize)
            return new(false, null, "invalid_signature_encoding");

        var deviceKeyId = Ed25519Crypto.ComputeDeviceKeyId(pubBytes);
        var message = CanonicalRequest.BuildDeviceProofMessage(
            expectedPurpose,
            proof.TenantSlug,
            expectedChallengeId,
            expectedNonceBase64Url,
            deviceKeyId,
            proof.TimestampUnix,
            proof.BodySha256Hex);

        if (!Ed25519Crypto.Verify(pubBytes, message, sigBytes))
            return new(false, null, "signature_verification_failed");

        return new(true, deviceKeyId, null);
    }
}
