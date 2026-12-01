using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Anids.CanonicalEvents.Layer1;

/// <summary>A point on the chain: sequence number plus the chain hash at that sequence.</summary>
public sealed record ChainPoint(long Sequence, string ChainHash);

public sealed record ChainVerificationResult(
    bool IsValid,
    int ChainedEntries,
    int LegacyEntries,
    string? BrokenAtRef,
    string? Error,
    ChainPoint? Head);

/// <summary>
/// Verification outcome for replay preflight: chain/sequence defects invalidate <see cref="ChainResult"/>,
/// while single-record content hash mismatches are isolated in <see cref="CorruptedContentIndices"/>.
/// </summary>
public sealed record ReplayVerificationResult(
    ChainVerificationResult ChainResult,
    IReadOnlySet<int> CorruptedContentIndices);

/// <summary>Provides cryptographic key material for keyed archive chain signing and verification (supports key rotation).</summary>
public interface IArchiveChainKeyProvider
{
    string ActiveKeyId { get; }

    bool TryGetKey(string keyId, out ReadOnlyMemory<byte> key);
}

/// <summary>Computes and verifies chain link integrity tags over canonical archive record payloads.</summary>
public interface IArchiveChainSigner
{
    string AlgorithmId { get; }

    /// <summary>
    /// Whether pre-chain legacy records (<c>ChainHash == null</c>) and unsigned legacy anchor/journal files
    /// are permitted during verification. Keyed signers MUST return <see langword="false"/> to prevent downgrade attacks.
    /// </summary>
    bool AllowUnchainedLegacyRecords => false;

    string ComputeLinkTag(ReadOnlySpan<byte> canonicalPayload);

    bool VerifyLinkTag(ReadOnlySpan<byte> canonicalPayload, string tag);
}

/// <summary>Unkeyed SHA-256 chain signer (default backward-compatible mode).</summary>
public sealed class Sha256ArchiveChainSigner : IArchiveChainSigner
{
    private const string Prefix = "sha256:";

    public static Sha256ArchiveChainSigner Instance { get; } = new();

    private Sha256ArchiveChainSigner() { }

    public string AlgorithmId => "sha256";

    public bool AllowUnchainedLegacyRecords => true;

    public string ComputeLinkTag(ReadOnlySpan<byte> canonicalPayload)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(canonicalPayload, hash);
        return $"{Prefix}{Convert.ToHexString(hash).ToLowerInvariant()}";
    }

    public bool VerifyLinkTag(ReadOnlySpan<byte> canonicalPayload, string tag)
    {
        if (string.IsNullOrEmpty(tag) || !tag.StartsWith(Prefix, StringComparison.Ordinal))
            return false;

        var hex = tag.AsSpan(Prefix.Length);
        if (!ArchiveChainKeyValidation.IsLowerHex(hex, SHA256.HashSizeInBytes * 2))
            return false;

        Span<byte> expected = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(canonicalPayload, expected);
        var actual = Convert.FromHexString(hex);
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
}

/// <summary>
/// Keyed HMAC-SHA256 chain signer supporting key rotation via key IDs (<c>hmac-sha256:&lt;keyId&gt;:&lt;hex&gt;</c>).
/// Rejects unkeyed <c>sha256:</c> tags to prevent algorithm downgrade attacks and verifies in constant time.
/// </summary>
public sealed class HmacSha256ArchiveChainSigner : IArchiveChainSigner
{
    private const string Prefix = "hmac-sha256:";
    private readonly IArchiveChainKeyProvider _keyProvider;

    public HmacSha256ArchiveChainSigner(IArchiveChainKeyProvider keyProvider)
    {
        ArgumentNullException.ThrowIfNull(keyProvider);
        ArchiveChainKeyValidation.ValidateKeyId(keyProvider.ActiveKeyId, nameof(keyProvider));
        if (!keyProvider.TryGetKey(keyProvider.ActiveKeyId, out var activeKey) ||
            activeKey.Length < ArchiveChainKeyValidation.MinimumKeyBytes)
        {
            throw new ArgumentException(
                $"Active archive chain key '{keyProvider.ActiveKeyId}' must exist and be at least {ArchiveChainKeyValidation.MinimumKeyBytes} bytes.",
                nameof(keyProvider));
        }

        _keyProvider = keyProvider;
    }

    public string AlgorithmId => "hmac-sha256";

    public bool AllowUnchainedLegacyRecords => false;

    public string ComputeLinkTag(ReadOnlySpan<byte> canonicalPayload)
    {
        var keyId = _keyProvider.ActiveKeyId;
        ArchiveChainKeyValidation.ValidateKeyId(keyId, nameof(_keyProvider));
        if (!_keyProvider.TryGetKey(keyId, out var key) || key.Length < ArchiveChainKeyValidation.MinimumKeyBytes)
            throw new InvalidOperationException($"Active archive chain key '{keyId}' is unavailable or shorter than {ArchiveChainKeyValidation.MinimumKeyBytes} bytes.");

        Span<byte> mac = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(key.Span, canonicalPayload, mac);
        return $"{Prefix}{keyId}:{Convert.ToHexString(mac).ToLowerInvariant()}";
    }

    public bool VerifyLinkTag(ReadOnlySpan<byte> canonicalPayload, string tag)
    {
        if (string.IsNullOrEmpty(tag) || !tag.StartsWith(Prefix, StringComparison.Ordinal))
            return false;

        var remainder = tag.AsSpan(Prefix.Length);
        var separator = remainder.IndexOf(':');
        if (separator <= 0 || separator >= remainder.Length - 1)
            return false;

        var keyId = remainder[..separator].ToString();
        var hex = remainder[(separator + 1)..];
        if (!ArchiveChainKeyValidation.IsLowerHex(hex, HMACSHA256.HashSizeInBytes * 2))
            return false;

        if (!_keyProvider.TryGetKey(keyId, out var key) || key.Length < ArchiveChainKeyValidation.MinimumKeyBytes)
            return false;

        Span<byte> expected = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(key.Span, canonicalPayload, expected);
        var actual = Convert.FromHexString(hex);
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
}

/// <summary>
/// In-memory key ring for <see cref="HmacSha256ArchiveChainSigner"/> supporting key rotation and explicit zeroization on dispose.
/// </summary>
public sealed class InMemoryArchiveChainKeyProvider : IArchiveChainKeyProvider, IDisposable
{
    private readonly Dictionary<string, byte[]> _keys;
    private readonly string _activeKeyId;
    private bool _disposed;

    public InMemoryArchiveChainKeyProvider(string activeKeyId, IReadOnlyDictionary<string, byte[]> keys)
    {
        ArchiveChainKeyValidation.ValidateKeyId(activeKeyId, nameof(activeKeyId));
        ArgumentNullException.ThrowIfNull(keys);
        if (keys.Count == 0)
            throw new ArgumentException("At least one archive chain key must be provided.", nameof(keys));

        var cloned = new Dictionary<string, byte[]>(keys.Count, StringComparer.Ordinal);
        foreach (var (id, rawKey) in keys)
        {
            ArchiveChainKeyValidation.ValidateKeyId(id, nameof(keys));
            if (rawKey is null || rawKey.Length < ArchiveChainKeyValidation.MinimumKeyBytes)
            {
                throw new ArgumentException(
                    $"Archive chain key '{id}' must be at least {ArchiveChainKeyValidation.MinimumKeyBytes} bytes.",
                    nameof(keys));
            }

            var copy = new byte[rawKey.Length];
            Buffer.BlockCopy(rawKey, 0, copy, 0, rawKey.Length);
            cloned[id] = copy;
        }

        if (!cloned.ContainsKey(activeKeyId))
            throw new ArgumentException($"Active key id '{activeKeyId}' was not found in the supplied key set.", nameof(activeKeyId));

        _keys = cloned;
        _activeKeyId = activeKeyId;
    }

    public InMemoryArchiveChainKeyProvider(string keyId, ReadOnlySpan<byte> key)
        : this(keyId, new Dictionary<string, byte[]>(StringComparer.Ordinal) { [keyId] = key.ToArray() })
    {
    }

    public string ActiveKeyId
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _activeKeyId;
        }
    }

    public bool TryGetKey(string keyId, out ReadOnlyMemory<byte> key)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_keys.TryGetValue(keyId, out var raw))
        {
            key = raw;
            return true;
        }

        key = ReadOnlyMemory<byte>.Empty;
        return false;
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        foreach (var raw in _keys.Values)
            CryptographicOperations.ZeroMemory(raw);
        _keys.Clear();
    }
}

/// <summary>
/// Loads a Base64-encoded HMAC-SHA256 key (&gt;= 256 bits) from an external environment variable outside the archive path.
/// </summary>
public sealed class EnvironmentVariableArchiveChainKeyProvider : IArchiveChainKeyProvider, IDisposable
{
    private readonly InMemoryArchiveChainKeyProvider _inner;

    public EnvironmentVariableArchiveChainKeyProvider(
        string keyId,
        string environmentVariableName,
        Func<string, string?>? getEnvironmentVariable = null)
    {
        ArchiveChainKeyValidation.ValidateKeyId(keyId, nameof(keyId));
        ArgumentException.ThrowIfNullOrWhiteSpace(environmentVariableName);

        var getter = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        var base64 = getter(environmentVariableName);
        if (string.IsNullOrWhiteSpace(base64))
            throw new InvalidOperationException($"Archive chain key environment variable '{environmentVariableName}' is not set.");

        byte[] keyBytes;
        try
        {
            keyBytes = Convert.FromBase64String(base64.Trim());
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException($"Archive chain key environment variable '{environmentVariableName}' is not valid Base64.", ex);
        }

        try
        {
            if (keyBytes.Length < ArchiveChainKeyValidation.MinimumKeyBytes)
            {
                throw new InvalidOperationException(
                    $"Archive chain key in '{environmentVariableName}' must be at least {ArchiveChainKeyValidation.MinimumKeyBytes} bytes.");
            }

            _inner = new InMemoryArchiveChainKeyProvider(keyId, keyBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    public string ActiveKeyId => _inner.ActiveKeyId;

    public bool TryGetKey(string keyId, out ReadOnlyMemory<byte> key) => _inner.TryGetKey(keyId, out key);

    public void Dispose() => _inner.Dispose();
}

internal static class ArchiveChainKeyValidation
{
    public const int MinimumKeyBytes = 32;

    public static void ValidateKeyId(string keyId, string paramName)
    {
        if (string.IsNullOrWhiteSpace(keyId) || keyId.Contains(':') || keyId.Any(char.IsWhiteSpace))
            throw new ArgumentException("Archive chain key id must be non-empty and must not contain ':' or whitespace.", paramName);
    }

    public static bool IsLowerHex(ReadOnlySpan<char> value, int expectedLength)
    {
        if (value.Length != expectedLength)
            return false;

        foreach (var c in value)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
                return false;
        }

        return true;
    }
}

/// <summary>
/// Hash chain over Layer 1 records. chain_hash(n) = Tag(chain_hash(n-1) || sequence || ref || content hash || provenance || archived time).
/// Supports unkeyed SHA-256 (default) or keyed HMAC-SHA256 via <see cref="IArchiveChainSigner"/> so an attacker with write access
/// to the archive file cannot forge or recompute chain links without the external signing key.
/// </summary>
public static class ArchiveChain
{
    public const string Genesis = "genesis";
    public const string MetadataDomainVersion = "anids-meta-v1";
    public const string AnchorDomainVersion = "anids-anchor-v1";
    public const string PurgeJournalDomainVersion = "anids-purge-journal-v1";

    public static byte[] BuildCanonicalMetadataPayloadBytes(string archiveStreamId, long currentPurgeGeneration) =>
        BuildLengthPrefixedFrames(
            MetadataDomainVersion,
            archiveStreamId,
            currentPurgeGeneration.ToString(CultureInfo.InvariantCulture));

    public static byte[] BuildCanonicalAnchorPayloadBytes(
        string archiveStreamId,
        long purgeGeneration,
        long sequence,
        string chainHash,
        long lastPurgedArchivedAtUtcTicks) =>
        BuildLengthPrefixedFrames(
            AnchorDomainVersion,
            archiveStreamId,
            purgeGeneration.ToString(CultureInfo.InvariantCulture),
            sequence.ToString(CultureInfo.InvariantCulture),
            chainHash,
            lastPurgedArchivedAtUtcTicks.ToString(CultureInfo.InvariantCulture));

    public static byte[] BuildCanonicalPurgeJournalPayloadBytes(
        string archiveStreamId,
        long purgeGeneration,
        long sequence,
        string chainHash,
        long lastPurgedArchivedAtUtcTicks) =>
        BuildLengthPrefixedFrames(
            PurgeJournalDomainVersion,
            archiveStreamId,
            purgeGeneration.ToString(CultureInfo.InvariantCulture),
            sequence.ToString(CultureInfo.InvariantCulture),
            chainHash,
            lastPurgedArchivedAtUtcTicks.ToString(CultureInfo.InvariantCulture));

    private static byte[] BuildLengthPrefixedFrames(params string[] fields)
    {
        var sb = new StringBuilder();
        foreach (var f in fields)
            sb.Append(f.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(f).Append('|');
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    public static byte[] BuildCanonicalPayloadBytes(NativeArchiveEntry e, string previous)
    {
        var fields = new[]
        {
            previous,
            e.Sequence.ToString(CultureInfo.InvariantCulture),
            e.RawRecordRef,
            e.RawRecordHash,
            e.SensorId,
            e.SensorEpoch,
            e.SensorProduct,
            e.SensorVersion,
            e.SensorConfigHash,
            e.ObservationPoint,
            e.NativeRecordId ?? "\u0000null",
            e.ArchivedAtUtc.UtcTicks.ToString(CultureInfo.InvariantCulture)
        };

        var sb = new StringBuilder();
        foreach (var f in fields)
            sb.Append(f.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(f).Append('|'); // length-prefixed: no ambiguity

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    public static string ComputeHash(NativeArchiveEntry e, string previous, IArchiveChainSigner? signer = null)
    {
        var effectiveSigner = signer ?? Sha256ArchiveChainSigner.Instance;
        return effectiveSigner.ComputeLinkTag(BuildCanonicalPayloadBytes(e, previous));
    }

    public static NativeArchiveEntry Seal(
        NativeArchiveEntry entry,
        long sequence,
        string previousChainHash,
        IArchiveChainSigner? signer = null)
    {
        var linked = entry with { Sequence = sequence, PreviousChainHash = previousChainHash };
        return linked with { ChainHash = ComputeHash(linked, previousChainHash, signer) };
    }

    public static ChainVerificationResult Verify(
        IReadOnlyList<NativeArchiveEntry> entries,
        ChainPoint? anchor = null,
        ChainPoint? expectedHead = null,
        IArchiveChainSigner? signer = null,
        bool? allowLegacyRecords = null) =>
        VerifyCore(
            entries,
            anchor,
            expectedHead,
            signer ?? Sha256ArchiveChainSigner.Instance,
            stopOnContentMismatch: true,
            requireTerminalExpectedHead: false,
            allowLegacyRecords: allowLegacyRecords).ChainResult;

    /// <summary>
    /// Verifies the archive chain, first-sequence invariant, and optional expected terminal head before replay,
    /// isolating single-record content hash mismatches so the pipeline can quarantine them when the chain is intact.
    /// </summary>
    public static ReplayVerificationResult VerifyForReplay(
        IReadOnlyList<NativeArchiveEntry> entries,
        ChainPoint? anchor = null,
        ChainPoint? expectedHead = null,
        IArchiveChainSigner? signer = null,
        bool? allowLegacyRecords = null) =>
        VerifyCore(
            entries,
            anchor,
            expectedHead,
            signer ?? Sha256ArchiveChainSigner.Instance,
            stopOnContentMismatch: false,
            requireTerminalExpectedHead: true,
            allowLegacyRecords: allowLegacyRecords);

    internal static long ResolveSequenceCeiling(IReadOnlyList<NativeArchiveEntry> entries)
    {
        long maxSeq = 0;
        foreach (var entry in entries)
        {
            if (TryParseRecordSequence(entry.RawRecordRef, out var parsed) && parsed > maxSeq)
                maxSeq = parsed;
        }
        return Math.Max(maxSeq, entries.Count);
    }

    internal static void ThrowIfStrictReplayInvalid(ArchiveReplaySnapshot snapshot)
    {
        var chainResult = snapshot.Verification.ChainResult;
        if (!chainResult.IsValid)
        {
            throw new ArchiveIntegrityException(
                $"Archive chain verification failed: {chainResult.Error}",
                chainResult.BrokenAtRef);
        }

        if (snapshot.Verification.CorruptedContentIndices.Count > 0)
        {
            var firstBadIndex = snapshot.Verification.CorruptedContentIndices.Min();
            var badEntry = snapshot.Entries[firstBadIndex];
            throw new ArchiveIntegrityException(
                $"Record content integrity check failed for '{badEntry.RawRecordRef}'.",
                badEntry.RawRecordRef);
        }
    }

    private static ReplayVerificationResult VerifyCore(
        IReadOnlyList<NativeArchiveEntry> entries,
        ChainPoint? anchor,
        ChainPoint? expectedHead,
        IArchiveChainSigner signer,
        bool stopOnContentMismatch,
        bool requireTerminalExpectedHead,
        bool? allowLegacyRecords)
    {
        var legacyAllowed = allowLegacyRecords ?? signer.AllowUnchainedLegacyRecords;
        var legacy = 0;
        long maxLegacyRefSeq = 0;
        var chained = new List<NativeArchiveEntry>();
        var corruptedContentIndices = new HashSet<int>();
        var expectedPrev = anchor?.ChainHash ?? Genesis;
        long? expectedSeq = anchor is null ? null : anchor.Sequence + 1;

        ReplayVerificationResult Fail(string reference, string error) =>
            new(new ChainVerificationResult(false, chained.Count, legacy, reference, error, HeadOf(chained)), corruptedContentIndices);

        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (!e.VerifyIntegrity())
            {
                if (stopOnContentMismatch)
                    return Fail(e.RawRecordRef, "record content does not match its content hash");

                corruptedContentIndices.Add(i);
            }

            if (!e.IsChained)
            {
                if (!legacyAllowed)
                {
                    return Fail(
                        e.RawRecordRef,
                        $"unchained record is not permitted under chain signer '{signer.AlgorithmId}'");
                }

                if (anchor is not null || chained.Count > 0)
                {
                    return Fail(
                        e.RawRecordRef,
                        "unchained record found after archive anchor or chained records");
                }

                legacy++;
                if (TryParseRecordSequence(e.RawRecordRef, out var parsed) && parsed > maxLegacyRefSeq)
                    maxLegacyRefSeq = parsed;
                continue;
            }

            // Without an anchor, the first chained sequence must start at 1 or immediately after any legacy prefix.
            expectedSeq ??= Math.Max(maxLegacyRefSeq, legacy) + 1;

            if (e.Sequence != expectedSeq.Value)
                return Fail(e.RawRecordRef, $"sequence gap or reorder: expected {expectedSeq}, found {e.Sequence}");

            if (!string.Equals(e.PreviousChainHash, expectedPrev, StringComparison.Ordinal))
                return Fail(e.RawRecordRef, "chain link broken: record was deleted, inserted or reordered");

            if (e.ChainHash is null || !signer.VerifyLinkTag(BuildCanonicalPayloadBytes(e, e.PreviousChainHash ?? string.Empty), e.ChainHash))
                return Fail(e.RawRecordRef, "chain hash mismatch: record fields were modified");

            chained.Add(e);
            expectedPrev = e.ChainHash!;
            expectedSeq = e.Sequence + 1;
        }

        var terminalHead = HeadOf(chained) ?? anchor;
        if (expectedHead is not null)
        {
            if (requireTerminalExpectedHead)
            {
                var ok = terminalHead is not null &&
                         terminalHead.Sequence == expectedHead.Sequence &&
                         string.Equals(terminalHead.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal);

                if (!ok)
                {
                    var brokenAt = chained.Count > 0 ? chained[^1].RawRecordRef : string.Empty;
                    return Fail(brokenAt, $"expected terminal head (sequence {expectedHead.Sequence}) does not match archive terminal head");
                }
            }
            else
            {
                var match = chained.FirstOrDefault(x => x.Sequence == expectedHead.Sequence);
                var ok = match is not null
                    ? string.Equals(match.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal)
                    : anchor is not null && anchor.Sequence == expectedHead.Sequence &&
                      string.Equals(anchor.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal);

                if (!ok)
                    return Fail(string.Empty, $"expected head (sequence {expectedHead.Sequence}) not found: archive truncated or rolled back");
            }
        }

        return new ReplayVerificationResult(
            new ChainVerificationResult(true, chained.Count, legacy, null, null, terminalHead),
            corruptedContentIndices);
    }

    internal static string FormatRawRecordRef(string sensorId, DateTimeOffset archivedAtUtc, long sequence)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sensorId);
        var escapedSensorId = Uri.EscapeDataString(sensorId);
        var utc = archivedAtUtc.ToUniversalTime();
        return string.Create(
            CultureInfo.InvariantCulture,
            $"archive://{escapedSensorId}/{utc:yyyy/MM/dd}/record-{sequence:D6}");
    }

    private static bool TryParseRecordSequence(string rawRecordRef, out long sequence)
    {
        var idx = rawRecordRef.LastIndexOf("record-", StringComparison.Ordinal);
        if (idx >= 0 && long.TryParse(
                rawRecordRef[(idx + "record-".Length)..],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out sequence))
        {
            return true;
        }

        sequence = 0;
        return false;
    }

    private static ChainPoint? HeadOf(List<NativeArchiveEntry> chained) =>
        chained.Count == 0 ? null : new ChainPoint(chained[^1].Sequence, chained[^1].ChainHash!);
}