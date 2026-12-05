using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using QilingGate.Domain;

namespace QilingGate.Signing;

public interface ISignerAdapter
{
    Task<SigningKeyRecord> GetPrimaryKeyAsync(CancellationToken ct = default);
    Task<SigningKeyRecord?> GetPublicKeyAsync(string keyId, CancellationToken ct = default);
    Task<IReadOnlyList<SigningKeyRecord>> ListKeysAsync(CancellationToken ct = default);
    Task<SignedEnvelope> SignPayloadAsync(ReadOnlyMemory<byte> payloadUtf8, CancellationToken ct = default);
    Task<bool> VerifyEnvelopeAsync(SignedEnvelope envelope, CancellationToken ct = default);
    Task<SigningKeyRecord> RotateKeyAsync(CancellationToken ct = default);
}

public sealed class LocalEd25519Signer : ISignerAdapter
{
    public const string AlgorithmName = "Ed25519";

    private sealed class StoredKey
    {
        public string KeyId { get; set; } = string.Empty;
        public string PublicKeyBase64Url { get; set; } = string.Empty;
        public string PrivateKeyWrappedBase64Url { get; set; } = string.Empty;
        public string? WrapNonceBase64Url { get; set; }
        public string? WrapTagBase64Url { get; set; }
        public bool IsPrimary { get; set; }
        public bool IsVerifyEnabled { get; set; } = true;
        public long CreatedAtUnix { get; set; }
        public long? RetiredAtUnix { get; set; }
    }

    private sealed class KeyringFile
    {
        public int Version { get; set; } = 2;
        public bool Encrypted { get; set; }
        public List<StoredKey> Keys { get; set; } = new();
    }

    private readonly string? _filePath;
    private readonly byte[]? _wrapKey;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, (SigningKeyRecord Meta, byte[] PrivateKey, byte[] PublicKey)> _keys = new(StringComparer.Ordinal);
    private string _primaryKeyId = string.Empty;

    public LocalEd25519Signer(string? filePath = null, byte[]? wrapKey32 = null, TimeProvider? clock = null)
    {
        _filePath = string.IsNullOrWhiteSpace(filePath) ? null : filePath;
        if (wrapKey32 is not null)
        {
            if (wrapKey32.Length != 32)
                throw new ArgumentException("Wrap key must be 32 bytes.", nameof(wrapKey32));
            _wrapKey = (byte[])wrapKey32.Clone();
        }
        _clock = clock ?? TimeProvider.System;
        LoadOrInitialize();
    }

    public static byte[] DeriveWrapKeyFromPepperSpec(string pepperSpec)
    {
        var ikm = SHA256.HashData(Encoding.UTF8.GetBytes("qiling-gate:keyring-ikm:" + pepperSpec.Trim()));
        var outKey = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, outKey, ReadOnlySpan<byte>.Empty, Encoding.UTF8.GetBytes("qiling-gate:keyring-wrap:v2"));
        return outKey;
    }

    private void LoadOrInitialize()
    {
        if (_filePath is not null && File.Exists(_filePath))
        {
            var json = File.ReadAllText(_filePath, Encoding.UTF8);
            var ring = JsonSerializer.Deserialize<KeyringFile>(json)
                ?? throw new InvalidOperationException($"Keyring file {_filePath} is corrupt.");

            foreach (var sk in ring.Keys)
            {
                var priv = UnwrapPrivateKey(sk, ring.Encrypted);
                var pub = Base64Url.Decode(sk.PublicKeyBase64Url);
                var meta = new SigningKeyRecord(sk.KeyId, AlgorithmName, sk.PublicKeyBase64Url, sk.IsPrimary, sk.IsVerifyEnabled, sk.CreatedAtUnix, sk.RetiredAtUnix);
                _keys[sk.KeyId] = (meta, priv, pub);
                if (sk.IsPrimary)
                    _primaryKeyId = sk.KeyId;
            }
            if (_keys.Count > 0 && !string.IsNullOrEmpty(_primaryKeyId))
                return;
        }

        AddNewPrimaryKeyUnlocked();
        PersistUnlocked();
    }

    private byte[] UnwrapPrivateKey(StoredKey sk, bool encrypted)
    {
        var raw = Base64Url.Decode(sk.PrivateKeyWrappedBase64Url);
        if (!encrypted)
            return raw;
        if (_wrapKey is null)
            throw new InvalidOperationException("Encrypted keyring requires wrap key derived from QILING_PEPPER.");
        var nonce = Base64Url.Decode(sk.WrapNonceBase64Url ?? throw new InvalidOperationException("Missing wrap nonce."));
        var tag = Base64Url.Decode(sk.WrapTagBase64Url ?? throw new InvalidOperationException("Missing wrap tag."));
        var plain = new byte[raw.Length];
        var aad = Encoding.UTF8.GetBytes("qg-key:" + sk.KeyId);
        using var gcm = new AesGcm(_wrapKey, 16);
        gcm.Decrypt(nonce, raw, tag, plain, aad);
        return plain;
    }

    private StoredKey WrapKey(SigningKeyRecord meta, byte[] priv)
    {
        if (_wrapKey is null)
        {
            return new StoredKey
            {
                KeyId = meta.KeyId,
                PublicKeyBase64Url = meta.PublicKeyBase64Url,
                PrivateKeyWrappedBase64Url = Base64Url.Encode(priv),
                IsPrimary = meta.IsPrimary,
                IsVerifyEnabled = meta.IsVerifyEnabled,
                CreatedAtUnix = meta.CreatedAtUnix,
                RetiredAtUnix = meta.RetiredAtUnix,
            };
        }

        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[priv.Length];
        var tag = new byte[16];
        var aad = Encoding.UTF8.GetBytes("qg-key:" + meta.KeyId);
        using var gcm = new AesGcm(_wrapKey, 16);
        gcm.Encrypt(nonce, priv, cipher, tag, aad);
        return new StoredKey
        {
            KeyId = meta.KeyId,
            PublicKeyBase64Url = meta.PublicKeyBase64Url,
            PrivateKeyWrappedBase64Url = Base64Url.Encode(cipher),
            WrapNonceBase64Url = Base64Url.Encode(nonce),
            WrapTagBase64Url = Base64Url.Encode(tag),
            IsPrimary = meta.IsPrimary,
            IsVerifyEnabled = meta.IsVerifyEnabled,
            CreatedAtUnix = meta.CreatedAtUnix,
            RetiredAtUnix = meta.RetiredAtUnix,
        };
    }

    private SigningKeyRecord AddNewPrimaryKeyUnlocked()
    {
        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        if (!string.IsNullOrEmpty(_primaryKeyId) && _keys.TryGetValue(_primaryKeyId, out var prev))
        {
            var retired = prev.Meta with { IsPrimary = false, IsVerifyEnabled = true, RetiredAtUnix = now };
            _keys[_primaryKeyId] = (retired, prev.PrivateKey, prev.PublicKey);
        }

        var (priv, pub) = Ed25519Crypto.GenerateKeyPair();
        var kidSuffix = Convert.ToHexString(SHA256.HashData(pub).AsSpan(0, 6)).ToLowerInvariant();
        var kid = $"ed25519_{now}_{kidSuffix}";
        var meta = new SigningKeyRecord(kid, AlgorithmName, Base64Url.Encode(pub), true, true, now, null);
        _keys[kid] = (meta, priv, pub);
        _primaryKeyId = kid;
        return meta;
    }

    private void PersistUnlocked()
    {
        if (_filePath is null) return;
        var dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var ring = new KeyringFile
        {
            Version = 2,
            Encrypted = _wrapKey is not null,
            Keys = _keys.Values.OrderBy(k => k.Meta.CreatedAtUnix).Select(k => WrapKey(k.Meta, k.PrivateKey)).ToList(),
        };
        var json = JsonSerializer.Serialize(ring, new JsonSerializerOptions { WriteIndented = true });
        var tmp = _filePath + ".tmp";
        File.WriteAllText(tmp, json, new UTF8Encoding(false));
        File.Move(tmp, _filePath, overwrite: true);
    }

    public async Task<SigningKeyRecord> GetPrimaryKeyAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try { return _keys[_primaryKeyId].Meta; }
        finally { _gate.Release(); }
    }

    public async Task<SigningKeyRecord?> GetPublicKeyAsync(string keyId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(keyId)) return null;
        await _gate.WaitAsync(ct);
        try { return _keys.TryGetValue(keyId, out var entry) && entry.Meta.IsVerifyEnabled ? entry.Meta : null; }
        finally { _gate.Release(); }
    }

    public async Task<IReadOnlyList<SigningKeyRecord>> ListKeysAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try { return _keys.Values.Select(k => k.Meta).OrderByDescending(k => k.CreatedAtUnix).ToList(); }
        finally { _gate.Release(); }
    }

    public async Task<SignedEnvelope> SignPayloadAsync(ReadOnlyMemory<byte> payloadUtf8, CancellationToken ct = default)
    {
        string kid;
        byte[] priv;
        await _gate.WaitAsync(ct);
        try
        {
            var entry = _keys[_primaryKeyId];
            kid = entry.Meta.KeyId;
            priv = entry.PrivateKey;
        }
        finally { _gate.Release(); }

        var payloadB64 = Base64Url.Encode(payloadUtf8.Span);
        var signingInput = Encoding.ASCII.GetBytes($"{AlgorithmName}.{kid}.{payloadB64}");
        var sig = Ed25519Crypto.Sign(priv, signingInput);
        return new SignedEnvelope(AlgorithmName, kid, payloadB64, Base64Url.Encode(sig));
    }

    public async Task<bool> VerifyEnvelopeAsync(SignedEnvelope envelope, CancellationToken ct = default)
    {
        if (envelope is null || envelope.Algorithm != AlgorithmName || string.IsNullOrWhiteSpace(envelope.KeyId))
            return false;

        byte[]? pub;
        await _gate.WaitAsync(ct);
        try
        {
            pub = _keys.TryGetValue(envelope.KeyId, out var entry) && entry.Meta.IsVerifyEnabled
                ? entry.PublicKey
                : null;
        }
        finally { _gate.Release(); }

        if (pub is null) return false;
        if (!Base64Url.TryDecode(envelope.SignatureBase64Url, out var sig)) return false;

        var signingInput = Encoding.ASCII.GetBytes($"{envelope.Algorithm}.{envelope.KeyId}.{envelope.PayloadBase64Url}");
        return Ed25519Crypto.Verify(pub, signingInput, sig);
    }

    public async Task<SigningKeyRecord> RotateKeyAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var meta = AddNewPrimaryKeyUnlocked();
            PersistUnlocked();
            return meta;
        }
        finally { _gate.Release(); }
    }
}

/// <summary>
/// Async TTL cache + bounded negative cache for unknown key IDs.
/// Fixes: 5 uncached Vault GETs per activation, rotation-gap ArgumentException, sync .GetAwaiter().GetResult(),
/// NullReferenceException on missing keys, and unthrottled unknown-kid remote DoS.
/// </summary>
public sealed class CachedSignerAdapter : ISignerAdapter
{
    private readonly ISignerAdapter _inner;
    private readonly TimeSpan _positiveTtl;
    private readonly TimeSpan _negativeTtl;
    private readonly int _maxNegativeEntries;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);

    private readonly ConcurrentDictionary<string, (SigningKeyRecord Key, long ExpiresAtUnix)> _posCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _negCache = new(StringComparer.Ordinal);
    private (IReadOnlyList<SigningKeyRecord> Keys, long ExpiresAtUnix)? _listCache;
    private (SigningKeyRecord Primary, long ExpiresAtUnix)? _primaryCache;

    public long InnerPublicKeyLookups => Interlocked.Read(ref _innerLookups);
    private long _innerLookups;

    public CachedSignerAdapter(
        ISignerAdapter inner,
        TimeSpan? positiveTtl = null,
        TimeSpan? negativeTtl = null,
        int maxNegativeEntries = 1024,
        TimeProvider? clock = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _positiveTtl = positiveTtl ?? TimeSpan.FromMinutes(5);
        _negativeTtl = negativeTtl ?? TimeSpan.FromSeconds(60);
        _maxNegativeEntries = Math.Max(32, maxNegativeEntries);
        _clock = clock ?? TimeProvider.System;
    }

    private long Now => _clock.GetUtcNow().ToUnixTimeSeconds();

    public async Task<SigningKeyRecord> GetPrimaryKeyAsync(CancellationToken ct = default)
    {
        var now = Now;
        var cached = _primaryCache;
        if (cached.HasValue && cached.Value.ExpiresAtUnix > now)
            return cached.Value.Primary;

        await _refreshLock.WaitAsync(ct);
        try
        {
            now = Now;
            if (_primaryCache.HasValue && _primaryCache.Value.ExpiresAtUnix > now)
                return _primaryCache.Value.Primary;

            var primary = await _inner.GetPrimaryKeyAsync(ct);
            var exp = now + (long)Math.Max(1, _positiveTtl.TotalSeconds);
            _primaryCache = (primary, exp);
            _posCache[primary.KeyId] = (primary, exp);
            _negCache.TryRemove(primary.KeyId, out _);
            return primary;
        }
        finally { _refreshLock.Release(); }
    }

    public async Task<SigningKeyRecord?> GetPublicKeyAsync(string keyId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(keyId) || keyId.Length > 128)
            return null;

        var now = Now;
        if (_posCache.TryGetValue(keyId, out var hit) && hit.ExpiresAtUnix > now)
            return hit.Key;

        if (_negCache.TryGetValue(keyId, out var negExp) && negExp > now)
            return null;

        await _refreshLock.WaitAsync(ct);
        try
        {
            now = Now;
            if (_posCache.TryGetValue(keyId, out hit) && hit.ExpiresAtUnix > now)
                return hit.Key;
            if (_negCache.TryGetValue(keyId, out negExp) && negExp > now)
                return null;

            Interlocked.Increment(ref _innerLookups);
            var key = await _inner.GetPublicKeyAsync(keyId, ct);
            if (key is not null)
            {
                _posCache[keyId] = (key, now + (long)Math.Max(1, _positiveTtl.TotalSeconds));
                _negCache.TryRemove(keyId, out _);
                return key;
            }

            if (_negCache.Count >= _maxNegativeEntries)
                EvictExpiredOrOldestNegative(now);
            _negCache[keyId] = now + (long)Math.Max(1, _negativeTtl.TotalSeconds);
            return null;
        }
        finally { _refreshLock.Release(); }
    }

    public async Task<IReadOnlyList<SigningKeyRecord>> ListKeysAsync(CancellationToken ct = default)
    {
        var now = Now;
        var cached = _listCache;
        if (cached.HasValue && cached.Value.ExpiresAtUnix > now)
            return cached.Value.Keys;

        await _refreshLock.WaitAsync(ct);
        try
        {
            now = Now;
            if (_listCache.HasValue && _listCache.Value.ExpiresAtUnix > now)
                return _listCache.Value.Keys;

            var list = await _inner.ListKeysAsync(ct);
            var exp = now + (long)Math.Max(1, _positiveTtl.TotalSeconds);
            _listCache = (list, exp);
            foreach (var k in list)
            {
                if (k.IsVerifyEnabled)
                {
                    _posCache[k.KeyId] = (k, exp);
                    _negCache.TryRemove(k.KeyId, out _);
                }
            }
            return list;
        }
        finally { _refreshLock.Release(); }
    }

    public Task<SignedEnvelope> SignPayloadAsync(ReadOnlyMemory<byte> payloadUtf8, CancellationToken ct = default) =>
        _inner.SignPayloadAsync(payloadUtf8, ct);

    public async Task<bool> VerifyEnvelopeAsync(SignedEnvelope envelope, CancellationToken ct = default)
    {
        if (envelope is null || string.IsNullOrWhiteSpace(envelope.KeyId) || envelope.Algorithm != LocalEd25519Signer.AlgorithmName)
            return false;

        var key = await GetPublicKeyAsync(envelope.KeyId, ct);
        if (key is null || !key.IsVerifyEnabled)
            return false;

        if (!Base64Url.TryDecode(key.PublicKeyBase64Url, out var pub) || !Base64Url.TryDecode(envelope.SignatureBase64Url, out var sig))
            return false;

        var signingInput = Encoding.ASCII.GetBytes($"{envelope.Algorithm}.{envelope.KeyId}.{envelope.PayloadBase64Url}");
        return Ed25519Crypto.Verify(pub, signingInput, sig);
    }

    public async Task<SigningKeyRecord> RotateKeyAsync(CancellationToken ct = default)
    {
        await _refreshLock.WaitAsync(ct);
        try
        {
            var rotated = await _inner.RotateKeyAsync(ct);
            _primaryCache = null;
            _listCache = null;
            _negCache.TryRemove(rotated.KeyId, out _);
            _posCache[rotated.KeyId] = (rotated, Now + (long)Math.Max(1, _positiveTtl.TotalSeconds));
            return rotated;
        }
        finally { _refreshLock.Release(); }
    }

    private void EvictExpiredOrOldestNegative(long now)
    {
        foreach (var kv in _negCache)
        {
            if (kv.Value <= now)
                _negCache.TryRemove(kv.Key, out _);
        }
        if (_negCache.Count >= _maxNegativeEntries)
        {
            foreach (var kv in _negCache.OrderBy(x => x.Value).Take(_maxNegativeEntries / 4))
                _negCache.TryRemove(kv.Key, out _);
        }
    }
}

/// <summary>
/// Optional external HashiCorp Vault Transit Ed25519 signer plugin.
/// Always wrap inside <see cref="CachedSignerAdapter"/>; strictly async with zero hardcoded loopback URLs.
/// </summary>
public sealed class VaultTransitSigner : ISignerAdapter
{
    private readonly HttpClient _http;
    private readonly string _mount;
    private readonly string _keyName;
    private readonly string _token;

    public VaultTransitSigner(HttpClient http, Uri baseAddress, string token, string keyName, string mount = "transit")
    {
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _http.BaseAddress = baseAddress ?? throw new ArgumentNullException(nameof(baseAddress));
        _token = string.IsNullOrWhiteSpace(token) ? throw new ArgumentException("Vault token is required.", nameof(token)) : token;
        _keyName = string.IsNullOrWhiteSpace(keyName) ? throw new ArgumentException("Vault key name is required.", nameof(keyName)) : keyName;
        _mount = mount.Trim('/');
    }

    public async Task<SigningKeyRecord> GetPrimaryKeyAsync(CancellationToken ct = default)
    {
        var keys = await ListKeysAsync(ct);
        return keys.FirstOrDefault(k => k.IsPrimary)
            ?? throw new InvalidOperationException($"Vault transit key '{_keyName}' has no primary version.");
    }

    public async Task<SigningKeyRecord?> GetPublicKeyAsync(string keyId, CancellationToken ct = default)
    {
        var keys = await ListKeysAsync(ct);
        return keys.FirstOrDefault(k => k.KeyId == keyId && k.IsVerifyEnabled);
    }

    public async Task<IReadOnlyList<SigningKeyRecord>> ListKeysAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Get, $"/v1/{_mount}/keys/{Uri.EscapeDataString(_keyName)}");
        using var res = await _http.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
        using var doc = await JsonDocument.ParseAsync(await res.Content.ReadAsStreamAsync(ct), cancellationToken: ct);

        var data = doc.RootElement.GetProperty("data");
        var latestVersion = data.GetProperty("latest_version").GetInt32();
        var minDecrypt = data.TryGetProperty("min_decryption_version", out var md) ? md.GetInt32() : 1;
        var list = new List<SigningKeyRecord>();

        foreach (var prop in data.GetProperty("keys").EnumerateObject())
        {
            if (!int.TryParse(prop.Name, out var ver)) continue;
            var pubB64 = prop.Value.GetProperty("public_key").GetString() ?? string.Empty;
            var pubRaw = Convert.FromBase64String(pubB64);
            var created = prop.Value.TryGetProperty("creation_time", out var ctEl) && DateTimeOffset.TryParse(ctEl.GetString(), out var dto)
                ? dto.ToUnixTimeSeconds()
                : 0L;
            list.Add(new SigningKeyRecord(
                $"vault:{_keyName}:v{ver}",
                LocalEd25519Signer.AlgorithmName,
                Base64Url.Encode(pubRaw),
                ver == latestVersion,
                ver >= minDecrypt,
                created,
                ver == latestVersion ? null : created));
        }

        return list.OrderByDescending(k => k.IsPrimary).ThenByDescending(k => k.CreatedAtUnix).ToList();
    }

    public async Task<SignedEnvelope> SignPayloadAsync(ReadOnlyMemory<byte> payloadUtf8, CancellationToken ct = default)
    {
        var primary = await GetPrimaryKeyAsync(ct);
        var payloadB64 = Base64Url.Encode(payloadUtf8.Span);
        var signingInput = Encoding.ASCII.GetBytes($"{LocalEd25519Signer.AlgorithmName}.{primary.KeyId}.{payloadB64}");

        var body = JsonSerializer.Serialize(new { input = Convert.ToBase64String(signingInput) });
        using var req = CreateRequest(HttpMethod.Post, $"/v1/{_mount}/sign/{Uri.EscapeDataString(_keyName)}");
        req.Content = new StringContent(body, Encoding.UTF8, "application/json");
        using var res = await _http.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();

        using var doc = await JsonDocument.ParseAsync(await res.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var vaultSig = doc.RootElement.GetProperty("data").GetProperty("signature").GetString()
            ?? throw new InvalidOperationException("Vault returned empty signature.");
        var parts = vaultSig.Split(':');
        if (parts.Length < 3)
            throw new InvalidOperationException($"Unexpected Vault signature format: {vaultSig}");
        var sigRaw = Convert.FromBase64String(parts[^1]);
        return new SignedEnvelope(LocalEd25519Signer.AlgorithmName, primary.KeyId, payloadB64, Base64Url.Encode(sigRaw));
    }

    public async Task<bool> VerifyEnvelopeAsync(SignedEnvelope envelope, CancellationToken ct = default)
    {
        var key = await GetPublicKeyAsync(envelope.KeyId, ct);
        if (key is null) return false;
        if (!Base64Url.TryDecode(key.PublicKeyBase64Url, out var pub) || !Base64Url.TryDecode(envelope.SignatureBase64Url, out var sig))
            return false;
        var signingInput = Encoding.ASCII.GetBytes($"{envelope.Algorithm}.{envelope.KeyId}.{envelope.PayloadBase64Url}");
        return Ed25519Crypto.Verify(pub, signingInput, sig);
    }

    public async Task<SigningKeyRecord> RotateKeyAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, $"/v1/{_mount}/keys/{Uri.EscapeDataString(_keyName)}/rotate");
        using var res = await _http.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
        return await GetPrimaryKeyAsync(ct);
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string path)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add("X-Vault-Token", _token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }
}
