using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace QilingGate.Domain;

public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    public static byte[] Decode(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            throw new FormatException("Base64Url input is empty.");

        var s = text.Trim().Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
            case 0: break;
            default: throw new FormatException("Invalid Base64Url length.");
        }
        return Convert.FromBase64String(s);
    }

    public static bool TryDecode(string? text, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(text))
            return false;
        try
        {
            bytes = Decode(text);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

public static class ConstantTime
{
    public static bool EqualsUtf8(string? a, string? b)
    {
        if (a is null || b is null)
            return false;
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        return CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    public static bool EqualsHex(string? a, string? b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b))
            return false;
        return EqualsUtf8(a.ToLowerInvariant(), b.ToLowerInvariant());
    }
}

/// <summary>
/// Single canonical pepper parser shared across all endpoints (fixes dual-host pepper derivation drift).
/// </summary>
public sealed class KeyHasher
{
    private static readonly char[] HumanAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ".ToCharArray();
    private readonly byte[] _pepper;

    public KeyHasher(byte[] pepper)
    {
        if (pepper is null || pepper.Length < 32)
            throw new ArgumentException("Pepper must contain at least 32 bytes of key material.", nameof(pepper));
        _pepper = (byte[])pepper.Clone();
    }

    public static KeyHasher FromConfig(string spec)
    {
        if (string.IsNullOrWhiteSpace(spec))
            throw new ArgumentException("Pepper specification is required. Use base64:<bytes>, hex:<hex>, or utf8:<passphrase>.", nameof(spec));

        var trimmed = spec.Trim();
        byte[] material;
        if (trimmed.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            material = Convert.FromBase64String(trimmed["base64:".Length..].Trim());
        }
        else if (trimmed.StartsWith("hex:", StringComparison.OrdinalIgnoreCase))
        {
            material = Convert.FromHexString(trimmed["hex:".Length..].Trim());
        }
        else if (trimmed.StartsWith("utf8:", StringComparison.OrdinalIgnoreCase))
        {
            var raw = trimmed["utf8:".Length..];
            if (raw.Length < 16)
                throw new ArgumentException("utf8: pepper passphrase must be at least 16 characters long.", nameof(spec));
            material = SHA256.HashData(Encoding.UTF8.GetBytes("qiling-gate:pepper:v2:" + raw));
        }
        else
        {
            throw new ArgumentException("Pepper must declare an explicit prefix: base64:, hex:, or utf8:.", nameof(spec));
        }

        return new KeyHasher(material);
    }

    public string HashSecret(string rawSecret, string domain)
    {
        if (string.IsNullOrEmpty(rawSecret))
            throw new ArgumentException("Secret cannot be empty.", nameof(rawSecret));
        var normalized = NormalizeIfLicense(rawSecret, domain);
        var input = Encoding.UTF8.GetBytes($"{domain.Length}:{domain}\n{normalized.Length}:{normalized}");
        var mac = HMACSHA256.HashData(_pepper, input);
        return Convert.ToHexString(mac).ToLowerInvariant();
    }

    public string HashLicenseKey(string licenseKey) => HashSecret(licenseKey, "license");
    public string HashRefreshToken(string refreshToken) => HashSecret(refreshToken, "refresh");
    public string HashAdminSessionToken(string sessionToken) => HashSecret(sessionToken, "admin_session");

    public static string NormalizeLicenseKey(string licenseKey)
    {
        var sb = new StringBuilder(licenseKey.Length);
        foreach (var ch in licenseKey.Trim())
        {
            if (ch == '-' || ch == ' ')
                continue;
            sb.Append(char.ToUpperInvariant(ch));
        }
        return sb.ToString();
    }

    public static (string PlainKey, string Prefix) GenerateLicenseKey(string prefixTag = "QG")
    {
        var cleanTag = new string(prefixTag.Trim().ToUpperInvariant().Where(char.IsLetterOrDigit).Take(4).ToArray());
        if (cleanTag.Length == 0) cleanTag = "QG";

        Span<byte> random = stackalloc byte[20];
        Span<char> chars = stackalloc char[5];
        RandomNumberGenerator.Fill(random);
        var groups = new string[4];
        for (var g = 0; g < 4; g++)
        {
            for (var i = 0; i < 5; i++)
            {
                chars[i] = HumanAlphabet[random[g * 5 + i] % HumanAlphabet.Length];
            }
            groups[g] = new string(chars);
        }

        var plain = $"{cleanTag}-{groups[0]}-{groups[1]}-{groups[2]}-{groups[3]}";
        var displayPrefix = $"{cleanTag}-{groups[0]}-****";
        return (plain, displayPrefix);
    }

    public static string GenerateOpaqueToken(string prefix, int byteLength = 32)
    {
        var buf = RandomNumberGenerator.GetBytes(byteLength);
        return $"{prefix}_{Base64Url.Encode(buf)}";
    }

    private static string NormalizeIfLicense(string value, string domain) =>
        domain == "license" ? NormalizeLicenseKey(value) : value;
}

public static class PasswordHasher
{
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int Iterations = 210_000;

    public static string Hash(string password)
    {
        if (string.IsNullOrEmpty(password) || password.Length < 8)
            throw new ArgumentException("Password must be at least 8 characters.", nameof(password));

        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashSize);
        return $"pbkdf2-sha256${Iterations}${Base64Url.Encode(salt)}${Base64Url.Encode(derived)}";
    }

    public static bool Verify(string password, string encoded)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(encoded))
            return false;

        var parts = encoded.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256")
            return false;
        if (!int.TryParse(parts[1], out var iterations) || iterations < 10_000 || iterations > 2_000_000)
            return false;
        if (!Base64Url.TryDecode(parts[2], out var salt) || !Base64Url.TryDecode(parts[3], out var expected))
            return false;

        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}

public static class Ed25519Crypto
{
    public const int PrivateKeySize = 32;
    public const int PublicKeySize = 32;
    public const int SignatureSize = 64;

    public static (byte[] PrivateKey, byte[] PublicKey) GenerateKeyPair()
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = gen.GenerateKeyPair();
        var priv = ((Ed25519PrivateKeyParameters)pair.Private).GetEncoded();
        var pub = ((Ed25519PublicKeyParameters)pair.Public).GetEncoded();
        return (priv, pub);
    }

    public static byte[] DerivePublicKey(byte[] privateKey)
    {
        if (privateKey.Length != PrivateKeySize)
            throw new ArgumentException("Ed25519 private key must be 32 bytes.", nameof(privateKey));
        var priv = new Ed25519PrivateKeyParameters(privateKey, 0);
        return priv.GeneratePublicKey().GetEncoded();
    }

    public static byte[] Sign(byte[] privateKey, ReadOnlySpan<byte> message)
    {
        if (privateKey.Length != PrivateKeySize)
            throw new ArgumentException("Ed25519 private key must be 32 bytes.", nameof(privateKey));
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(privateKey, 0));
        signer.BlockUpdate(message);
        return signer.GenerateSignature();
    }

    public static bool Verify(byte[] publicKey, ReadOnlySpan<byte> message, byte[] signature)
    {
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize)
            return false;
        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
            verifier.BlockUpdate(message);
            return verifier.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }

    public static string ComputeDeviceKeyId(byte[] publicKey)
    {
        if (publicKey.Length != PublicKeySize)
            throw new ArgumentException("Ed25519 public key must be 32 bytes.", nameof(publicKey));
        var hash = SHA256.HashData(publicKey);
        return "dk_" + Convert.ToHexString(hash.AsSpan(0, 12)).ToLowerInvariant();
    }
}

/// <summary>
/// Ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM content key envelope bound to lease AAD.
/// </summary>
public static class ContentEnvelopeCrypto
{
    public const string AlgorithmName = "ECDH-P256-HKDF-SHA256-AES256GCM";
    private static readonly byte[] HkdfInfo = Encoding.UTF8.GetBytes("qiling-gate:content-envelope:v2");

    public static ContentKeyEnvelope Seal(
        byte[] recipientPublicKeySpki,
        ReadOnlySpan<byte> plaintextKey,
        ReadOnlySpan<byte> associatedData)
    {
        if (plaintextKey.IsEmpty || plaintextKey.Length > 4096)
            throw new ArgumentOutOfRangeException(nameof(plaintextKey), "Plaintext key size must be 1..4096 bytes.");

        using var recipient = ECDiffieHellman.Create();
        recipient.ImportSubjectPublicKeyInfo(recipientPublicKeySpki, out _);

        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var sharedSecret = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);
        var ephSpki = ephemeral.ExportSubjectPublicKeyInfo();

        Span<byte> salt = stackalloc byte[32];
        SHA256.HashData(ephSpki, salt);
        Span<byte> aesKey = stackalloc byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, aesKey, salt, HkdfInfo);
        CryptographicOperations.ZeroMemory(sharedSecret);

        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[plaintextKey.Length];
        var tag = new byte[16];
        using (var gcm = new AesGcm(aesKey, 16))
        {
            gcm.Encrypt(nonce, plaintextKey, ciphertext, tag, associatedData);
        }
        CryptographicOperations.ZeroMemory(aesKey);

        return new ContentKeyEnvelope(
            AlgorithmName,
            Base64Url.Encode(ephSpki),
            Base64Url.Encode(nonce),
            Base64Url.Encode(ciphertext),
            Base64Url.Encode(tag),
            Base64Url.Encode(associatedData));
    }

    public static byte[] Open(byte[] recipientPrivateKeyPkcs8, ContentKeyEnvelope envelope, ReadOnlySpan<byte> expectedAad)
    {
        if (envelope.Algorithm != AlgorithmName)
            throw new CryptographicException($"Unsupported envelope algorithm: {envelope.Algorithm}");

        var aad = Base64Url.Decode(envelope.AadBase64Url);
        if (!CryptographicOperations.FixedTimeEquals(aad, expectedAad))
            throw new CryptographicException("Envelope AAD does not match expected binding context.");

        var ephSpki = Base64Url.Decode(envelope.EphemeralPublicKeySpkiBase64Url);
        var nonce = Base64Url.Decode(envelope.NonceBase64Url);
        var ciphertext = Base64Url.Decode(envelope.CiphertextBase64Url);
        var tag = Base64Url.Decode(envelope.TagBase64Url);

        using var recipient = ECDiffieHellman.Create();
        recipient.ImportPkcs8PrivateKey(recipientPrivateKeyPkcs8, out _);

        using var ephemeral = ECDiffieHellman.Create();
        ephemeral.ImportSubjectPublicKeyInfo(ephSpki, out _);

        var sharedSecret = recipient.DeriveRawSecretAgreement(ephemeral.PublicKey);
        Span<byte> salt = stackalloc byte[32];
        SHA256.HashData(ephSpki, salt);
        Span<byte> aesKey = stackalloc byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, aesKey, salt, HkdfInfo);
        CryptographicOperations.ZeroMemory(sharedSecret);

        var plaintext = new byte[ciphertext.Length];
        try
        {
            using var gcm = new AesGcm(aesKey, 16);
            gcm.Decrypt(nonce, ciphertext, tag, plaintext, expectedAad);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aesKey);
        }
    }
}
