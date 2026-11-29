//using System.Security.Cryptography;
//using System.Text;
//using System.Text.Json;

//namespace Anids.CanonicalEvents.Layer1;

///// <summary>
///// Persistent NDJSON append-only Layer 1 archive on disk with SHA-256 tamper verification,
///// retention-policy pruning, role-based access control, and full replay support.
///// </summary>
//public sealed class AppendOnlyFileNativeArchive : INativeArchive
//{
//    private readonly string _archiveFilePath;
//    private readonly RetentionPolicy _retentionPolicy;
//    private readonly IArchiveAccessPolicy _accessPolicy;
//    private readonly object _fileLock = new();
//    private long _sequence;

//    public AppendOnlyFileNativeArchive(
//        string archiveFilePath,
//        RetentionPolicy? retentionPolicy = null,
//        IArchiveAccessPolicy? accessPolicy = null)
//    {
//        ArgumentException.ThrowIfNullOrWhiteSpace(archiveFilePath);
//        _archiveFilePath = archiveFilePath;
//        _retentionPolicy = retentionPolicy ?? new RetentionPolicy(TimeSpan.FromDays(30));
//        _accessPolicy = accessPolicy ?? new RoleBasedArchiveAccessPolicy();

//        var dir = Path.GetDirectoryName(_archiveFilePath);
//        if (!string.IsNullOrWhiteSpace(dir))
//            Directory.CreateDirectory(dir);

//        if (File.Exists(_archiveFilePath))
//            _sequence = ResolveHighestSequence();
//    }

//    public NativeArchiveEntry Append(
//        string rawJson,
//        string sensorId,
//        string sensorEpoch,
//        string sensorProduct,
//        string sensorVersion,
//        string sensorConfigHash,
//        string observationPoint,
//        string? nativeRecordId = null,
//        DateTimeOffset? archiveTimestampUtc = null,
//        string actorRole = "admin")
//    {
//        EnsureAuthorized(actorRole, ArchiveOperation.Append);
//        ArgumentException.ThrowIfNullOrWhiteSpace(rawJson);

//        var now = (archiveTimestampUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
//        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawJson));
//        var hashString = $"sha256:{Convert.ToHexString(hashBytes).ToLowerInvariant()}";

//        lock (_fileLock)
//        {
//            _sequence++;
//            var rawRef = $"archive://{sensorId}/{now:yyyy/MM/dd}/record-{_sequence:D6}";
//            var entry = new NativeArchiveEntry(
//                RawRecordRef: rawRef,
//                RawRecordHash: hashString,
//                SensorId: sensorId,
//                SensorEpoch: sensorEpoch,
//                SensorProduct: sensorProduct,
//                SensorVersion: sensorVersion,
//                SensorConfigHash: sensorConfigHash,
//                ObservationPoint: observationPoint,
//                NativeRecordId: nativeRecordId,
//                ArchivedAtUtc: now,
//                RawJson: rawJson
//            );

//            var line = JsonSerializer.Serialize(entry);
//            File.AppendAllText(_archiveFilePath, line + Environment.NewLine, Encoding.UTF8);
//            return entry;
//        }
//    }

//    public NativeArchiveEntry? GetByRef(string rawRecordRef, string actorRole = "admin")
//    {
//        EnsureAuthorized(actorRole, ArchiveOperation.Read);
//        return ReadAllInternal().FirstOrDefault(e => string.Equals(e.RawRecordRef, rawRecordRef, StringComparison.Ordinal));
//    }

//    public IReadOnlyList<NativeArchiveEntry> ReplayAll(string actorRole = "admin")
//    {
//        EnsureAuthorized(actorRole, ArchiveOperation.Replay);
//        return ReadAllInternal();
//    }

//    public int PurgeExpired(DateTimeOffset nowUtc, string actorRole = "admin")
//    {
//        EnsureAuthorized(actorRole, ArchiveOperation.Purge);
//        lock (_fileLock)
//        {
//            if (!File.Exists(_archiveFilePath))
//                return 0;

//            var all = ReadAllInternal();
//            var kept = all.Where(e => !_retentionPolicy.IsExpired(e, nowUtc)).ToList();
//            var removed = all.Count - kept.Count;

//            if (removed > 0)
//            {
//                var tempPath = _archiveFilePath + ".tmp";
//                File.WriteAllLines(tempPath, kept.Select(e => JsonSerializer.Serialize(e)), Encoding.UTF8);
//                File.Move(tempPath, _archiveFilePath, overwrite: true);
//            }

//            return removed;
//        }
//    }

//    private IReadOnlyList<NativeArchiveEntry> ReadAllInternal()
//    {
//        lock (_fileLock)
//        {
//            if (!File.Exists(_archiveFilePath))
//                return Array.Empty<NativeArchiveEntry>();

//            var result = new List<NativeArchiveEntry>();
//            foreach (var line in File.ReadLines(_archiveFilePath, Encoding.UTF8))
//            {
//                if (string.IsNullOrWhiteSpace(line)) continue;
//                var entry = JsonSerializer.Deserialize<NativeArchiveEntry>(line);
//                if (entry is not null)
//                    result.Add(entry);
//            }
//            return result;
//        }
//    }

//    private long ResolveHighestSequence()
//    {
//        long maxSeq = 0;
//        long count = 0;

//        foreach (var entry in ReadAllInternal())
//        {
//            count++;
//            var idx = entry.RawRecordRef.LastIndexOf("record-", StringComparison.Ordinal);
//            if (idx >= 0 && long.TryParse(entry.RawRecordRef[(idx + "record-".Length)..], out var parsed) && parsed > maxSeq)
//            {
//                maxSeq = parsed;
//            }
//        }

//        return Math.Max(maxSeq, count);
//    }

//    private void EnsureAuthorized(string actorRole, ArchiveOperation operation)
//    {
//        if (!_accessPolicy.IsAuthorized(actorRole, operation))
//            throw new UnauthorizedAccessException($"Role '{actorRole}' is not authorized for archive operation '{operation}'.");
//    }
//}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Anids.CanonicalEvents.Layer1;

/// <summary>
/// Persistent NDJSON Layer 1 archive with SHA-256 content hashes, a hash chain across records,
/// retention pruning of the expired PREFIX (anchored in a sidecar file so the chain stays verifiable),
/// role-based access control, and full replay. Legacy lines without chain fields are still readable.
/// </summary>
public sealed class AppendOnlyFileNativeArchive : INativeArchive
{
    private readonly string _archiveFilePath;
    private readonly string _anchorFilePath;
    private readonly RetentionPolicy _retentionPolicy;
    private readonly IArchiveAccessPolicy _accessPolicy;
    private readonly object _fileLock = new();
    private long _sequence;
    private long _headSequence;
    private string _headHash = ArchiveChain.Genesis;

    public AppendOnlyFileNativeArchive(
        string archiveFilePath,
        RetentionPolicy? retentionPolicy = null,
        IArchiveAccessPolicy? accessPolicy = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archiveFilePath);
        _archiveFilePath = archiveFilePath;
        _anchorFilePath = archiveFilePath + ".anchor";
        _retentionPolicy = retentionPolicy ?? new RetentionPolicy(TimeSpan.FromDays(30));
        _accessPolicy = accessPolicy ?? new RoleBasedArchiveAccessPolicy();

        var dir = Path.GetDirectoryName(_archiveFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        RecoverState();
    }

    public NativeArchiveEntry Append(
        string rawJson,
        string sensorId,
        string sensorEpoch,
        string sensorProduct,
        string sensorVersion,
        string sensorConfigHash,
        string observationPoint,
        string? nativeRecordId = null,
        DateTimeOffset? archiveTimestampUtc = null,
        string actorRole = "admin")
    {
        EnsureAuthorized(actorRole, ArchiveOperation.Append);
        ArgumentException.ThrowIfNullOrWhiteSpace(rawJson);

        var now = (archiveTimestampUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawJson));
        var hashString = $"sha256:{Convert.ToHexString(hashBytes).ToLowerInvariant()}";

        lock (_fileLock)
        {
            var nextSequence = _sequence + 1;
            var rawRef = $"archive://{sensorId}/{now:yyyy/MM/dd}/record-{nextSequence:D6}";
            var entry = new NativeArchiveEntry(
                RawRecordRef: rawRef,
                RawRecordHash: hashString,
                SensorId: sensorId,
                SensorEpoch: sensorEpoch,
                SensorProduct: sensorProduct,
                SensorVersion: sensorVersion,
                SensorConfigHash: sensorConfigHash,
                ObservationPoint: observationPoint,
                NativeRecordId: nativeRecordId,
                ArchivedAtUtc: now,
                RawJson: rawJson
            );

            var sealedEntry = ArchiveChain.Seal(entry, nextSequence, _headHash);
            var line = JsonSerializer.Serialize(sealedEntry);
            File.AppendAllText(_archiveFilePath, line + Environment.NewLine, Encoding.UTF8);

            _sequence = nextSequence;
            _headHash = sealedEntry.ChainHash!;
            _headSequence = nextSequence;
            return sealedEntry;
        }
    }

    public NativeArchiveEntry? GetByRef(string rawRecordRef, string actorRole = "admin")
    {
        EnsureAuthorized(actorRole, ArchiveOperation.Read);
        return ReadAllInternal().FirstOrDefault(e => string.Equals(e.RawRecordRef, rawRecordRef, StringComparison.Ordinal));
    }

    public IReadOnlyList<NativeArchiveEntry> ReplayAll(string actorRole = "admin")
    {
        EnsureAuthorized(actorRole, ArchiveOperation.Replay);
        return ReadAllInternal();
    }

    public int PurgeExpired(DateTimeOffset nowUtc, string actorRole = "admin")
    {
        EnsureAuthorized(actorRole, ArchiveOperation.Purge);
        lock (_fileLock)
        {
            if (!File.Exists(_archiveFilePath))
                return 0;

            var all = ReadAllInternal();
            var prefix = all.TakeWhile(e => _retentionPolicy.IsExpired(e, nowUtc)).ToList();
            if (prefix.Count == 0)
                return 0;

            var kept = all.Skip(prefix.Count).ToList();
            var lastChained = prefix.LastOrDefault(e => e.IsChained);
            var newAnchor = lastChained is not null
                ? new ChainPoint(lastChained.Sequence, lastChained.ChainHash!)
                : ReadAnchor();

            var tempData = _archiveFilePath + ".tmp";
            var tempAnchor = _anchorFilePath + ".tmp";
            File.WriteAllLines(tempData, kept.Select(e => JsonSerializer.Serialize(e)), Encoding.UTF8);
            if (newAnchor is not null)
                File.WriteAllText(tempAnchor, JsonSerializer.Serialize(newAnchor), Encoding.UTF8);

            // Small non-atomic window between the two moves; verification would report a broken link if a crash lands here.
            File.Move(tempData, _archiveFilePath, overwrite: true);
            if (newAnchor is not null)
                File.Move(tempAnchor, _anchorFilePath, overwrite: true);

            return prefix.Count;
        }
    }

    public ChainPoint? GetChainHead(string actorRole = "admin")
    {
        EnsureAuthorized(actorRole, ArchiveOperation.Read);
        lock (_fileLock)
        {
            return _headHash == ArchiveChain.Genesis ? null : new ChainPoint(_headSequence, _headHash);
        }
    }

    public ChainVerificationResult VerifyChain(string actorRole = "admin", ChainPoint? expectedHead = null)
    {
        EnsureAuthorized(actorRole, ArchiveOperation.Read);
        lock (_fileLock)
        {
            try
            {
                return ArchiveChain.Verify(ReadAllInternal(), ReadAnchor(), expectedHead);
            }
            catch (JsonException ex)
            {
                return new ChainVerificationResult(false, 0, 0, null, $"archive file contains an unreadable record: {ex.Message}", null);
            }
        }
    }

    private void RecoverState()
    {
        lock (_fileLock)
        {
            var entries = ReadAllInternal();
            var anchor = ReadAnchor();

            _sequence = Math.Max(ResolveHighestSequence(entries), anchor?.Sequence ?? 0);

            var lastChained = entries.LastOrDefault(e => e.IsChained);
            if (lastChained is not null)
            {
                _headHash = lastChained.ChainHash!;
                _headSequence = lastChained.Sequence;
            }
            else if (anchor is not null)
            {
                _headHash = anchor.ChainHash;
                _headSequence = anchor.Sequence;
            }
        }
    }

    private ChainPoint? ReadAnchor()
    {
        if (!File.Exists(_anchorFilePath))
            return null;
        return JsonSerializer.Deserialize<ChainPoint>(File.ReadAllText(_anchorFilePath, Encoding.UTF8));
    }

    private IReadOnlyList<NativeArchiveEntry> ReadAllInternal()
    {
        lock (_fileLock)
        {
            if (!File.Exists(_archiveFilePath))
                return Array.Empty<NativeArchiveEntry>();

            var result = new List<NativeArchiveEntry>();
            foreach (var line in File.ReadLines(_archiveFilePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var entry = JsonSerializer.Deserialize<NativeArchiveEntry>(line);
                if (entry is not null)
                    result.Add(entry);
            }
            return result;
        }
    }

    private static long ResolveHighestSequence(IReadOnlyList<NativeArchiveEntry> entries)
    {
        long maxSeq = 0;
        foreach (var entry in entries)
        {
            var idx = entry.RawRecordRef.LastIndexOf("record-", StringComparison.Ordinal);
            if (idx >= 0 && long.TryParse(entry.RawRecordRef[(idx + "record-".Length)..], out var parsed) && parsed > maxSeq)
                maxSeq = parsed;
        }
        return Math.Max(maxSeq, entries.Count);
    }

    private void EnsureAuthorized(string actorRole, ArchiveOperation operation)
    {
        if (!_accessPolicy.IsAuthorized(actorRole, operation))
            throw new UnauthorizedAccessException($"Role '{actorRole}' is not authorized for archive operation '{operation}'.");
    }
}