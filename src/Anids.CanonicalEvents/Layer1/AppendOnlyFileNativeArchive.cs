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
/// Authenticated store entry point for the persistent NDJSON Layer 1 archive.
/// Consumers access archive operations exclusively via scoped sessions opened with a verified <see cref="ArchiveToken"/>.
/// </summary>
public sealed class AppendOnlyFileNativeArchive : IArchiveStore
{
    private static readonly RoleBasedArchiveAccessPolicy AccessPolicy = new();

    private readonly IArchiveAuthenticator _authenticator;
    private readonly Engine _engine;

    public AppendOnlyFileNativeArchive(
        string archiveFilePath,
        IArchiveAuthenticator authenticator,
        RetentionPolicy? retentionPolicy = null,
        IArchiveChainSigner? chainSigner = null)
        : this(archiveFilePath, authenticator, retentionPolicy, writeStreamFactory: null, chainSigner: chainSigner)
    {
    }

    internal AppendOnlyFileNativeArchive(
        string archiveFilePath,
        IArchiveAuthenticator authenticator,
        RetentionPolicy? retentionPolicy,
        Func<string, FileStream>? writeStreamFactory,
        IArchiveChainSigner? chainSigner = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(archiveFilePath);
        ArgumentNullException.ThrowIfNull(authenticator);

        _authenticator = authenticator;
        _engine = new Engine(
            archiveFilePath,
            retentionPolicy ?? new RetentionPolicy(TimeSpan.FromDays(30)),
            writeStreamFactory,
            chainSigner ?? Sha256ArchiveChainSigner.Instance);
    }

    public IVerifiedNativeArchive OpenSession(ArchiveToken token)
    {
        _authenticator.Authenticate(token);
        return new AuthenticatedArchiveSession(_engine, token, _authenticator, AccessPolicy);
    }

    private sealed class Engine : IArchiveEngine
    {
        private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        private sealed record PurgeJournal(ChainPoint NewAnchor);

        private readonly string _archiveFilePath;
        private readonly string _anchorFilePath;
        private readonly string _purgeJournalPath;
        private readonly RetentionPolicy _retentionPolicy;
        private readonly Func<string, FileStream> _writeStreamFactory;
        private readonly IArchiveChainSigner _chainSigner;
        private readonly object _fileLock = new();
        private readonly Dictionary<string, (long Offset, int Length)> _refIndex = new(StringComparer.Ordinal);
        private long _sequence;
        private long _headSequence;
        private string _headHash = ArchiveChain.Genesis;
        private bool _requiresRecovery;

        public Engine(
            string archiveFilePath,
            RetentionPolicy retentionPolicy,
            Func<string, FileStream>? writeStreamFactory,
            IArchiveChainSigner chainSigner)
        {
            _archiveFilePath = archiveFilePath;
            _anchorFilePath = archiveFilePath + ".anchor";
            _purgeJournalPath = archiveFilePath + ".purge-journal";
            _retentionPolicy = retentionPolicy;
            _writeStreamFactory = writeStreamFactory ?? DefaultOpenWriteStream;
            _chainSigner = chainSigner;

            var dir = Path.GetDirectoryName(_archiveFilePath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            RecoverState();
        }

        private static FileStream DefaultOpenWriteStream(string path) =>
            new(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);

        public NativeArchiveEntry Append(
            string rawJson,
            string sensorId,
            string sensorEpoch,
            string sensorProduct,
            string sensorVersion,
            string sensorConfigHash,
            string observationPoint,
            string? nativeRecordId,
            DateTimeOffset? archiveTimestampUtc)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(rawJson);

        var now = (archiveTimestampUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawJson));
        var hashString = $"sha256:{Convert.ToHexString(hashBytes).ToLowerInvariant()}";

        lock (_fileLock)
        {
            if (_requiresRecovery)
                throw new InvalidOperationException("Archive state requires recovery after an unrecovered write failure; reopen the archive before appending.");

            var nextSequence = _sequence + 1;
            var rawRef = ArchiveChain.FormatRawRecordRef(sensorId, now, nextSequence);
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

            var sealedEntry = ArchiveChain.Seal(entry, nextSequence, _headHash, _chainSigner);
            var line = JsonSerializer.Serialize(sealedEntry);

            var persistedToDisk = false;
            long recordOffset;
            int recordLength;
            try
            {
                using var stream = _writeStreamFactory(_archiveFilePath);
                var preWriteLength = stream.Length;
                var needsLeadingNewline = false;
                if (preWriteLength > 0)
                {
                    stream.Seek(-1, SeekOrigin.End);
                    needsLeadingNewline = stream.ReadByte() != '\n';
                }

                var leadingNewlineBytes = needsLeadingNewline ? Utf8NoBom.GetByteCount(Environment.NewLine) : 0;
                recordOffset = preWriteLength + leadingNewlineBytes;
                recordLength = Utf8NoBom.GetByteCount(line);

                var textToWrite = (needsLeadingNewline ? Environment.NewLine : string.Empty) + line + Environment.NewLine;
                var payloadBytes = Utf8NoBom.GetBytes(textToWrite);

                stream.Position = preWriteLength;
                try
                {
                    stream.Write(payloadBytes, 0, payloadBytes.Length);
                    stream.Flush(flushToDisk: true);
                    persistedToDisk = true;
                }
                catch
                {
                    try
                    {
                        stream.SetLength(preWriteLength);
                        stream.Flush(flushToDisk: true);
                    }
                    catch
                    {
                        _requiresRecovery = true;
                    }
                    throw;
                }
            }
            catch
            {
                if (persistedToDisk)
                    _requiresRecovery = true;
                throw;
            }

            _sequence = nextSequence;
            _headHash = sealedEntry.ChainHash!;
            _headSequence = nextSequence;
            _refIndex[rawRef] = (recordOffset, recordLength);
            return sealedEntry;
        }
    }

    public NativeArchiveEntry? GetByRef(string rawRecordRef)
    {
        if (string.IsNullOrWhiteSpace(rawRecordRef))
            return null;

        lock (_fileLock)
        {
            if (!_refIndex.TryGetValue(rawRecordRef, out var loc) || !File.Exists(_archiveFilePath))
                return null;

            using var stream = new FileStream(_archiveFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (loc.Offset < 0 || loc.Length <= 0 || loc.Offset + loc.Length > stream.Length)
                return null;

            stream.Seek(loc.Offset, SeekOrigin.Begin);
            var buffer = new byte[loc.Length];
            stream.ReadExactly(buffer);

            var entry = JsonSerializer.Deserialize<NativeArchiveEntry>(TrimAsciiWhitespace(buffer));
            ValidateRequiredEntryFields(entry);
            return string.Equals(entry!.RawRecordRef, rawRecordRef, StringComparison.Ordinal) ? entry : null;
        }
    }

    public IEnumerable<NativeArchiveEntry> StreamAll()
    {
        long snapshotLength;
        lock (_fileLock)
        {
            if (!File.Exists(_archiveFilePath))
                return Array.Empty<NativeArchiveEntry>();

            snapshotLength = new FileInfo(_archiveFilePath).Length;
        }

        return StreamUpToLength(snapshotLength);
    }

    private IEnumerable<NativeArchiveEntry> StreamUpToLength(long snapshotLength)
    {
        if (snapshotLength <= 0)
            yield break;

        using var fileStream = new FileStream(_archiveFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var bounded = new BoundedReadStream(fileStream, snapshotLength);
        using var reader = new StreamReader(bounded, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 4096, leaveOpen: false);

        var lineNumber = 0;
        while (reader.ReadLine() is { } line)
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line))
                continue;

            yield return DeserializeAndValidateLine(line, lineNumber);
        }
    }

    public ArchiveReplaySnapshot ReplayVerifiedSnapshot(ChainPoint? expectedHead)
    {
        lock (_fileLock)
        {
            var (entries, anchor) = ReadSnapshotUnlocked();
            var verification = ArchiveChain.VerifyForReplay(entries, anchor, expectedHead, _chainSigner);
            return new ArchiveReplaySnapshot(entries, verification);
        }
    }

    public IReadOnlyList<NativeArchiveEntry> ReplayAll(ChainPoint? expectedHead)
    {
        var snapshot = ReplayVerifiedSnapshot(expectedHead);
        ArchiveChain.ThrowIfStrictReplayInvalid(snapshot);
        return snapshot.Entries;
    }

    public int PurgeExpired(DateTimeOffset nowUtc)
    {
        lock (_fileLock)
        {
            if (!File.Exists(_archiveFilePath))
                return 0;

            var all = ReadAllUnlocked();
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
            var rebuiltIndex = new Dictionary<string, (long Offset, int Length)>(kept.Count, StringComparer.Ordinal);
            var newlineBytes = Utf8NoBom.GetBytes(Environment.NewLine);

            using (var dataStream = new FileStream(tempData, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                long offset = 0;
                foreach (var entry in kept)
                {
                    var lineBytes = Utf8NoBom.GetBytes(JsonSerializer.Serialize(entry));
                    dataStream.Write(lineBytes, 0, lineBytes.Length);
                    dataStream.Write(newlineBytes, 0, newlineBytes.Length);
                    rebuiltIndex[entry.RawRecordRef] = (offset, lineBytes.Length);
                    offset += lineBytes.Length + newlineBytes.Length;
                }
                dataStream.Flush(flushToDisk: true);
            }

            if (newAnchor is not null)
            {
                WriteDurableText(tempAnchor, JsonSerializer.Serialize(newAnchor));
                // Persist purge intent BEFORE swapping the data file so RecoverState can complete or roll back on crash.
                WriteDurableText(_purgeJournalPath, JsonSerializer.Serialize(new PurgeJournal(newAnchor)));
            }

            File.Move(tempData, _archiveFilePath, overwrite: true);
            if (newAnchor is not null)
            {
                File.Move(tempAnchor, _anchorFilePath, overwrite: true);
                DeleteIfExists(_purgeJournalPath);
            }

            _refIndex.Clear();
            foreach (var kvp in rebuiltIndex)
                _refIndex[kvp.Key] = kvp.Value;

            return prefix.Count;
        }
    }

    public ChainPoint? GetChainHead()
    {
        lock (_fileLock)
        {
            return _headHash == ArchiveChain.Genesis ? null : new ChainPoint(_headSequence, _headHash);
        }
    }

    public ChainVerificationResult VerifyChain(ChainPoint? expectedHead)
    {
        lock (_fileLock)
        {
            try
            {
                var (entries, anchor) = ReadSnapshotUnlocked();
                return ArchiveChain.Verify(entries, anchor, expectedHead, _chainSigner);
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
            var entries = RecoverEntriesAndRepairTail();
            RecoverInterruptedPurge(entries);
            var anchor = ReadAnchor();

            _sequence = Math.Max(ArchiveChain.ResolveSequenceCeiling(entries), anchor?.Sequence ?? 0);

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

    private void RecoverInterruptedPurge(IReadOnlyList<NativeArchiveEntry> entries)
    {
        if (!File.Exists(_purgeJournalPath))
            return;

        PurgeJournal? journal = null;
        try
        {
            var json = File.ReadAllText(_purgeJournalPath, Encoding.UTF8);
            journal = JsonSerializer.Deserialize<PurgeJournal>(json);
        }
        catch (JsonException)
        {
            journal = null;
        }

        var tempData = _archiveFilePath + ".tmp";
        var tempAnchor = _anchorFilePath + ".tmp";

        if (journal?.NewAnchor is { Sequence: > 0 } newAnchor && !string.IsNullOrWhiteSpace(newAnchor.ChainHash))
        {
            var firstChained = entries.FirstOrDefault(e => e.IsChained);
            var dataWasSwapped = firstChained is null || firstChained.Sequence == newAnchor.Sequence + 1;
            if (dataWasSwapped)
            {
                WriteDurableText(tempAnchor, JsonSerializer.Serialize(newAnchor));
                File.Move(tempAnchor, _anchorFilePath, overwrite: true);
            }
        }

        DeleteIfExists(tempData);
        DeleteIfExists(tempAnchor);
        DeleteIfExists(_purgeJournalPath);
    }

    private static void WriteDurableText(string path, string content)
    {
        var bytes = Utf8NoBom.GetBytes(content);
        using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush(flushToDisk: true);
    }

    private static void DeleteIfExists(string path)
    {
        if (File.Exists(path))
            File.Delete(path);
    }

    private IReadOnlyList<NativeArchiveEntry> RecoverEntriesAndRepairTail()
    {
        if (!File.Exists(_archiveFilePath))
            return Array.Empty<NativeArchiveEntry>();

        byte[] fileBytes;
        using (var readStream = new FileStream(_archiveFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            fileBytes = new byte[readStream.Length];
            readStream.ReadExactly(fileBytes);
        }

        if (fileBytes.Length == 0)
            return Array.Empty<NativeArchiveEntry>();

        var offset = (fileBytes.Length >= 3 && fileBytes[0] == 0xEF && fileBytes[1] == 0xBB && fileBytes[2] == 0xBF) ? 3 : 0;
        var segments = new List<(int Start, int End, bool HasNewline, int LineNumber)>();
        var physicalLineNumber = 0;

        while (offset < fileBytes.Length)
        {
            physicalLineNumber++;
            var nlOffset = Array.IndexOf(fileBytes, (byte)'\n', offset);
            var end = nlOffset >= 0 ? nlOffset + 1 : fileBytes.Length;
            var hasNewline = nlOffset >= 0;

            var trimmed = TrimAsciiWhitespace(fileBytes.AsSpan(offset, end - offset));
            if (!trimmed.IsEmpty)
                segments.Add((offset, end, hasNewline, physicalLineNumber));

            offset = end;
        }

        var entries = new List<NativeArchiveEntry>(segments.Count);
        long lastValidEndOffset = 0;
        var needsTruncate = false;
        var needsTrailingNewline = false;

        for (var i = 0; i < segments.Count; i++)
        {
            var seg = segments[i];
            var isLast = i == segments.Count - 1;
            var trimmed = TrimAsciiWhitespace(fileBytes.AsSpan(seg.Start, seg.End - seg.Start));

            try
            {
                var entry = JsonSerializer.Deserialize<NativeArchiveEntry>(trimmed);
                ValidateRequiredEntryFields(entry, seg.LineNumber);

                entries.Add(entry!);
                _refIndex[entry!.RawRecordRef] = (seg.Start, seg.End - seg.Start);
                lastValidEndOffset = seg.End;

                if (isLast && !seg.HasNewline)
                    needsTrailingNewline = true;
            }
            catch (JsonException ex)
            {
                if (isLast && !seg.HasNewline && IsTruncatedJsonRecord(trimmed))
                {
                    needsTruncate = true;
                    break;
                }

                if (ex.Message.StartsWith("Archive line ", StringComparison.Ordinal))
                    throw;

                throw new JsonException($"Archive line {seg.LineNumber} is invalid JSON: {ex.Message}", ex);
            }
        }

        if (needsTruncate)
        {
            using var repairStream = DefaultOpenWriteStream(_archiveFilePath);
            repairStream.SetLength(lastValidEndOffset);
            repairStream.Flush(flushToDisk: true);
        }
        else if (needsTrailingNewline)
        {
            var nlBytes = Utf8NoBom.GetBytes(Environment.NewLine);
            using var repairStream = DefaultOpenWriteStream(_archiveFilePath);
            repairStream.Seek(0, SeekOrigin.End);
            repairStream.Write(nlBytes, 0, nlBytes.Length);
            repairStream.Flush(flushToDisk: true);
        }

        return entries;
    }

    private static NativeArchiveEntry DeserializeAndValidateLine(string line, int lineNumber)
    {
        NativeArchiveEntry? entry;
        try
        {
            entry = JsonSerializer.Deserialize<NativeArchiveEntry>(line);
        }
        catch (JsonException ex)
        {
            throw new JsonException($"Archive line {lineNumber} is invalid JSON: {ex.Message}", ex);
        }

        ValidateRequiredEntryFields(entry, lineNumber);
        return entry!;
    }

    private static void ValidateRequiredEntryFields(NativeArchiveEntry? entry, int? lineNumber = null)
    {
        var location = lineNumber.HasValue ? $"Archive line {lineNumber.Value}" : "Archive record";
        if (entry is null)
            throw new JsonException($"{location} deserialized to null.");

        if (string.IsNullOrWhiteSpace(entry.RawRecordRef) ||
            string.IsNullOrWhiteSpace(entry.RawRecordHash) ||
            string.IsNullOrWhiteSpace(entry.SensorId) ||
            string.IsNullOrWhiteSpace(entry.SensorEpoch) ||
            string.IsNullOrWhiteSpace(entry.SensorProduct) ||
            string.IsNullOrWhiteSpace(entry.SensorVersion) ||
            string.IsNullOrWhiteSpace(entry.SensorConfigHash) ||
            string.IsNullOrWhiteSpace(entry.ObservationPoint) ||
            entry.ArchivedAtUtc == default ||
            string.IsNullOrWhiteSpace(entry.RawJson))
        {
            throw new JsonException($"{location} is missing required fields.");
        }
    }

    private static ReadOnlySpan<byte> TrimAsciiWhitespace(ReadOnlySpan<byte> span)
    {
        var start = 0;
        while (start < span.Length && span[start] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
            start++;

        var end = span.Length - 1;
        while (end >= start && span[end] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
            end--;

        return start > end ? ReadOnlySpan<byte>.Empty : span.Slice(start, end - start + 1);
    }

    private static bool IsTruncatedJsonRecord(ReadOnlySpan<byte> trimmedBytes)
    {
        if (trimmedBytes.IsEmpty)
            return false;

        var reader = new Utf8JsonReader(trimmedBytes, isFinalBlock: false, state: default);
        var startedObject = false;
        try
        {
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.StartObject && reader.CurrentDepth == 0)
                    startedObject = true;

                if (reader.TokenType == JsonTokenType.EndObject && reader.CurrentDepth == 0)
                    return false; // Complete JSON object, not truncated.
            }

            return startedObject;
        }
        catch (JsonException)
        {
            return false; // Malformed JSON syntax, not a clean truncation.
        }
    }

    private ChainPoint? ReadAnchor()
    {
        if (!File.Exists(_anchorFilePath))
            return null;

        using var stream = new FileStream(_anchorFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var anchor = JsonSerializer.Deserialize<ChainPoint>(reader.ReadToEnd());
        if (anchor is null || anchor.Sequence <= 0 || string.IsNullOrWhiteSpace(anchor.ChainHash))
            throw new JsonException("Archive anchor file is invalid.");

        return anchor;
    }

    private IReadOnlyList<NativeArchiveEntry> ReadAllInternal()
    {
        lock (_fileLock)
        {
            return ReadAllUnlocked();
        }
    }

    private IReadOnlyList<NativeArchiveEntry> ReadAllUnlocked()
    {
        if (!File.Exists(_archiveFilePath))
            return Array.Empty<NativeArchiveEntry>();

        using var stream = new FileStream(_archiveFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return ReadEntriesFromStream(stream);
    }

    private (IReadOnlyList<NativeArchiveEntry> Entries, ChainPoint? Anchor) ReadSnapshotUnlocked()
    {
        if (!File.Exists(_archiveFilePath))
            return (Array.Empty<NativeArchiveEntry>(), ReadAnchor());

        using var stream = new FileStream(_archiveFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var entries = ReadEntriesFromStream(stream);
        var anchor = ReadAnchor();
        return (entries, anchor);
    }

    private static List<NativeArchiveEntry> ReadEntriesFromStream(Stream stream)
    {
        var result = new List<NativeArchiveEntry>();
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
        var lineNumber = 0;
        while (reader.ReadLine() is { } line)
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line)) continue;
            result.Add(DeserializeAndValidateLine(line, lineNumber));
        }
        return result;
    }

    private sealed class BoundedReadStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _maxBytes;
        private long _remaining;

        public BoundedReadStream(Stream inner, long maxBytes)
        {
            _inner = inner;
            _maxBytes = maxBytes;
            _remaining = maxBytes;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _maxBytes;
        public override long Position
        {
            get => _maxBytes - _remaining;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_remaining <= 0)
                return 0;

            var toRead = (int)Math.Min(count, _remaining);
            var read = _inner.Read(buffer, offset, toRead);
            _remaining -= read;
            return read;
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                _inner.Dispose();
            base.Dispose(disposing);
        }
    }
    }
}