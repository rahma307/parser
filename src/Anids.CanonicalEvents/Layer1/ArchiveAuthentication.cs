using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Anids.CanonicalEvents.Layer1;

public enum ArchiveRole
{
    Ingestor = 1,
    Analyst = 2,
    Admin = 3
}

/// <summary>Immutable ECDSA P-256 signed bearer token bound to a specific actor, role, and UTC validity window.</summary>
public sealed record ArchiveToken(
    string TokenId,
    string ActorId,
    ArchiveRole Role,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string Signature);

/// <summary>Verified caller identity produced exclusively by <see cref="IArchiveAuthenticator"/>.</summary>
public sealed class ArchivePrincipal
{
    internal ArchivePrincipal(
        string tokenId,
        string actorId,
        ArchiveRole role,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc)
    {
        TokenId = tokenId;
        ActorId = actorId;
        Role = role;
        IssuedAtUtc = issuedAtUtc;
        ExpiresAtUtc = expiresAtUtc;
    }

    public string TokenId { get; }
    public string ActorId { get; }
    public ArchiveRole Role { get; }
    public DateTimeOffset IssuedAtUtc { get; }
    public DateTimeOffset ExpiresAtUtc { get; }
}

public interface IArchiveTokenIssuer
{
    ArchiveToken Issue(string actorId, ArchiveRole role, TimeSpan lifetime);
}

public interface IArchiveAuthenticator
{
    ArchivePrincipal Authenticate(ArchiveToken token);
}

internal static class ArchiveTokenProtocol
{
    public const string ProtocolVersion = "anids-archive-token-v1";
    public const string NistP256Oid = "1.2.840.10045.3.1.7";
    public const int TokenIdHexLength = 32;
    public const int SignatureHexLength = 128;

    private static readonly byte[] ColonByte = [(byte)':'];
    private static readonly byte[] PipeByte = [(byte)'|'];

    public static void EnsureNistP256(ECDsa key, string paramName)
    {
        ArgumentNullException.ThrowIfNull(key, paramName);

        var parameters = key.ExportParameters(includePrivateParameters: false);
        var isP256 =
            key.KeySize == 256 &&
            parameters.Curve.IsNamed &&
            string.Equals(parameters.Curve.Oid?.Value, NistP256Oid, StringComparison.Ordinal);

        if (!isP256)
            throw new ArgumentException("ECDSA key must use the NIST P-256 curve (OID 1.2.840.10045.3.1.7).", paramName);
    }

    public static ECDsa ClonePrivateNistP256(ECDsa privateKey, string paramName)
    {
        EnsureNistP256(privateKey, paramName);
        var parameters = privateKey.ExportParameters(includePrivateParameters: true);
        if (parameters.D is not { Length: > 0 })
            throw new ArgumentException("ECDSA token issuer requires a private key.", paramName);

        return ECDsa.Create(parameters);
    }

    public static ECDsa ImportPublicSpkiNistP256(ReadOnlySpan<byte> publicKeySpki, string paramName)
    {
        if (publicKeySpki.IsEmpty)
            throw new ArgumentException("Public key SPKI must not be empty.", paramName);

        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(publicKeySpki, out var bytesRead);
            if (bytesRead != publicKeySpki.Length)
                throw new ArgumentException("Invalid SubjectPublicKeyInfo payload length.", paramName);

            EnsureNistP256(key, paramName);
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public static byte[] BuildCanonicalPayloadBytes(
        string tokenId,
        string actorId,
        ArchiveRole role,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc)
    {
        using var ms = new MemoryStream();
        WriteFrame(ms, ProtocolVersion);
        WriteFrame(ms, tokenId);
        WriteFrame(ms, actorId);
        WriteFrame(ms, ((int)role).ToString(CultureInfo.InvariantCulture));
        WriteFrame(ms, issuedAtUtc.UtcTicks.ToString(CultureInfo.InvariantCulture));
        WriteFrame(ms, expiresAtUtc.UtcTicks.ToString(CultureInfo.InvariantCulture));
        return ms.ToArray();
    }

    public static bool IsLowerHex(string? value, int expectedLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length != expectedLength)
            return false;

        foreach (var c in value)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
                return false;
        }

        return true;
    }

    private static void WriteFrame(MemoryStream ms, string value)
    {
        var utf8Bytes = Encoding.UTF8.GetBytes(value);
        var lengthBytes = Encoding.UTF8.GetBytes(utf8Bytes.Length.ToString(CultureInfo.InvariantCulture));
        ms.Write(lengthBytes);
        ms.Write(ColonByte);
        ms.Write(utf8Bytes);
        ms.Write(PipeByte);
    }
}

/// <summary>
/// Issues NIST P-256 ECDSA signed archive tokens. Intended strictly for the composition root / authority host;
/// clones passed private keys into an isolated instance without taking ownership of the caller's <see cref="ECDsa"/>.
/// </summary>
public sealed class EcdsaArchiveTokenIssuer : IArchiveTokenIssuer, IDisposable
{
    public static readonly TimeSpan DefaultMaxTokenLifetime = TimeSpan.FromHours(24);

    private readonly ECDsa _privateKey;
    private readonly byte[] _publicKeySpki;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _maxTokenLifetime;
    private bool _disposed;

    public EcdsaArchiveTokenIssuer(
        ECDsa privateKey,
        TimeProvider? timeProvider = null,
        TimeSpan? maxTokenLifetime = null)
    {
        var maxLifetime = maxTokenLifetime ?? DefaultMaxTokenLifetime;
        if (maxLifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maxTokenLifetime), "Maximum token lifetime must be positive.");

        _privateKey = ArchiveTokenProtocol.ClonePrivateNistP256(privateKey, nameof(privateKey));
        _publicKeySpki = _privateKey.ExportSubjectPublicKeyInfo();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _maxTokenLifetime = maxLifetime;
    }

    public static EcdsaArchiveTokenIssuer CreateEphemeral(
        TimeProvider? timeProvider = null,
        TimeSpan? maxTokenLifetime = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new EcdsaArchiveTokenIssuer(key, timeProvider, maxTokenLifetime);
    }

    public byte[] ExportPublicKeySpki()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _publicKeySpki.ToArray();
    }

    public ArchiveToken Issue(string actorId, ArchiveRole role, TimeSpan lifetime)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(actorId);

        if (!Enum.IsDefined(role))
            throw new ArgumentOutOfRangeException(nameof(role), "Archive role is undefined.");

        if (lifetime <= TimeSpan.Zero || lifetime > _maxTokenLifetime)
            throw new ArgumentOutOfRangeException(nameof(lifetime), "Token lifetime must be positive and within the allowed maximum.");

        var issuedAtUtc = _timeProvider.GetUtcNow().ToUniversalTime();
        var expiresAtUtc = issuedAtUtc.Add(lifetime);
        var tokenId = Guid.NewGuid().ToString("N");

        var payload = ArchiveTokenProtocol.BuildCanonicalPayloadBytes(tokenId, actorId, role, issuedAtUtc, expiresAtUtc);
        var signatureBytes = _privateKey.SignData(
            payload,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var signatureHex = Convert.ToHexString(signatureBytes).ToLowerInvariant();

        return new ArchiveToken(tokenId, actorId, role, issuedAtUtc, expiresAtUtc, signatureHex);
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _privateKey.Dispose();
    }
}

/// <summary>
/// Public-key-only ECDSA NIST P-256 authenticator for <see cref="ArchiveToken"/> values.
/// Imports SubjectPublicKeyInfo into an isolated key handle and enforces format, time-window, and signature checks.
/// </summary>
public sealed class EcdsaArchiveAuthenticator : IArchiveAuthenticator, IDisposable
{
    private readonly ECDsa _publicKey;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _maxFutureClockSkew;
    private readonly TimeSpan _maxTokenLifetime;
    private bool _disposed;

    public EcdsaArchiveAuthenticator(
        ReadOnlySpan<byte> publicKeySpki,
        TimeProvider? timeProvider = null,
        TimeSpan? maxFutureClockSkew = null,
        TimeSpan? maxTokenLifetime = null)
    {
        var skew = maxFutureClockSkew ?? TimeSpan.Zero;
        if (skew < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maxFutureClockSkew), "Clock skew allowance must not be negative.");

        var maxLifetime = maxTokenLifetime ?? EcdsaArchiveTokenIssuer.DefaultMaxTokenLifetime;
        if (maxLifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maxTokenLifetime), "Maximum token lifetime must be positive.");

        _publicKey = ArchiveTokenProtocol.ImportPublicSpkiNistP256(publicKeySpki, nameof(publicKeySpki));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _maxFutureClockSkew = skew;
        _maxTokenLifetime = maxLifetime;
    }

    public ArchivePrincipal Authenticate(ArchiveToken token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (token is null ||
            !ArchiveTokenProtocol.IsLowerHex(token.TokenId, ArchiveTokenProtocol.TokenIdHexLength) ||
            string.IsNullOrWhiteSpace(token.ActorId) ||
            !Enum.IsDefined(token.Role) ||
            !ArchiveTokenProtocol.IsLowerHex(token.Signature, ArchiveTokenProtocol.SignatureHexLength) ||
            token.ExpiresAtUtc <= token.IssuedAtUtc ||
            (token.ExpiresAtUtc - token.IssuedAtUtc) > _maxTokenLifetime)
        {
            throw new UnauthorizedAccessException("Archive token authentication failed.");
        }

        var nowUtc = _timeProvider.GetUtcNow().ToUniversalTime();
        if (token.IssuedAtUtc > nowUtc.Add(_maxFutureClockSkew) || nowUtc >= token.ExpiresAtUtc)
            throw new UnauthorizedAccessException("Archive token is outside its valid lifetime window.");

        var payload = ArchiveTokenProtocol.BuildCanonicalPayloadBytes(
            token.TokenId,
            token.ActorId,
            token.Role,
            token.IssuedAtUtc,
            token.ExpiresAtUtc);
        var signatureBytes = Convert.FromHexString(token.Signature);

        if (!_publicKey.VerifyData(
                payload,
                signatureBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            throw new UnauthorizedAccessException("Archive token signature verification failed.");
        }

        return new ArchivePrincipal(
            token.TokenId,
            token.ActorId,
            token.Role,
            token.IssuedAtUtc,
            token.ExpiresAtUtc);
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _publicKey.Dispose();
    }
}
