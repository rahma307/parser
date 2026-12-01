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

        private sealed record SignedArchiveMetadata(
            string ArchiveStreamId,
            long CurrentPurgeGeneration,
            string MetaTag);

        private sealed record SignedAnchorEnvelope(
            long Sequence,
            string ChainHash,
            string? ArchiveStreamId = null,
            long PurgeGeneration = 0,
            long LastPurgedArchivedAtUtcTicks = 0,
            string? AnchorTag = null);

        private sealed record PurgeJournal(
            ChainPoint NewAnchor,
            string? ArchiveStreamId = null,
            long PurgeGeneration = 0,
            long LastPurgedArchivedAtUtcTicks = 0,
            string? JournalTag = null);

        private readonly string _archiveFilePath;
        private readonly string _metaFilePath;
        private readonly string _anchorFilePath;
        private readonly string _purgeJournalPath;
        private readonly RetentionPolicy _retentionPolicy;
        private readonly Func<string, FileStream> _writeStreamFactory;
        private readonly IArchiveChainSigner _chainSigner;
        private readonly object _fileLock = new();
        private readonly Dictionary<string, (long Offset, int Length)> _refIndex = new(StringComparer.Ordinal);
        private string _archiveStreamId = Guid.NewGuid().ToString("N");
        private long _currentPurgeGeneration;
        private long _lastPurgedArchivedAtUtcTicks;
        private long _sequence;
        private long _headSequence;
        private string _headHash = ArchiveChain.Genesis;
        private bool _requiresRecovery;
        private string? _latchedIntegrityError;

        public Engine(
            string archiveFilePath,
            RetentionPolicy retentionPolicy,
            Func<string, FileStream>? writeStreamFactory,
            IArchiveChainSigner chainSigner)
        {
            _archiveFilePath = archiveFilePath;
            _metaFilePath = archiveFilePath + ".meta";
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

            EnsureIntegrityBeforeMutationUnlocked();
            EnsureMetadataPersistedUnlocked();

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
            var (entries, anchor, integrityError) = ReadSnapshotWithIntegrityUnlocked();
            if (integrityError is not null)
            {
                var failed = new ChainVerificationResult(false, 0, 0, null, integrityError, null);
                return new ArchiveReplaySnapshot(entries, new ReplayVerificationResult(failed, new HashSet<int>()));
            }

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

            EnsureIntegrityBeforeMutationUnlocked();
            EnsureMetadataPersistedUnlocked();

            var all = ReadAllUnlocked();
            var prefix = all.TakeWhile(e => _retentionPolicy.IsExpired(e, nowUtc)).ToList();
            if (prefix.Count == 0)
                return 0;

            var kept = all.Skip(prefix.Count).ToList();
            var lastChained = prefix.LastOrDefault(e => e.IsChained);
            var (existingAnchor, _, existingAnchorErr) = TryReadVerifiedAnchorUnlocked(_archiveStreamId, _currentPurgeGeneration);
            if (existingAnchorErr is not null)
                throw new ArchiveIntegrityException($"Cannot purge archive with invalid anchor: {existingAnchorErr}");

            var newAnchor = lastChained is not null
                ? new ChainPoint(lastChained.Sequence, lastChained.ChainHash!)
                : existingAnchor;

            var maxPurgedTicks = Math.Max(
                _lastPurgedArchivedAtUtcTicks,
                prefix.Max(e => e.ArchivedAtUtc.ToUniversalTime().UtcTicks));
            var nextGeneration = newAnchor is not null ? _currentPurgeGeneration + 1 : _currentPurgeGeneration;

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
                var anchorEnvelope = CreateSignedAnchorEnvelope(
                    _archiveStreamId, nextGeneration, newAnchor.Sequence, newAnchor.ChainHash, maxPurgedTicks);
                WriteDurableText(tempAnchor, JsonSerializer.Serialize(anchorEnvelope));

                var journalPayload = ArchiveChain.BuildCanonicalPurgeJournalPayloadBytes(
                    _archiveStreamId, nextGeneration, newAnchor.Sequence, newAnchor.ChainHash, maxPurgedTicks);
                var journalTag = _chainSigner.ComputeLinkTag(journalPayload);
                var journal = new PurgeJournal(newAnchor, _archiveStreamId, nextGeneration, maxPurgedTicks, journalTag);

                // Persist signed purge intent BEFORE swapping the data file so RecoverState can complete or roll back safely.
                WriteDurableText(_purgeJournalPath, JsonSerializer.Serialize(journal));
            }

            File.Move(tempData, _archiveFilePath, overwrite: true);
            if (newAnchor is not null)
            {
                File.Move(tempAnchor, _anchorFilePath, overwrite: true);
                WriteSignedMetadataAtomicallyUnlocked(_archiveStreamId, nextGeneration);
                _currentPurgeGeneration = nextGeneration;
                _lastPurgedArchivedAtUtcTicks = maxPurgedTicks;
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
                var (entries, anchor, integrityError) = ReadSnapshotWithIntegrityUnlocked();
                if (integrityError is not null)
                    return new ChainVerificationResult(false, 0, 0, null, integrityError, null);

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
            var (meta, metaErr) = TryReadVerifiedMetadataUnlocked(requirePresent: false);
            if (meta is not null)
            {
                _archiveStreamId = meta.ArchiveStreamId;
                _currentPurgeGeneration = meta.CurrentPurgeGeneration;
            }
            else if (metaErr is not null)
            {
                // Do not throw in constructor (supports opening with rotated/revoked keys before calling VerifyChain).
                _latchedIntegrityError = metaErr;
            }

            RecoverInterruptedPurge(entries, meta);

            // Re-read metadata & anchor after potential crash-recovery completion.
            var hasPersistedRecordsOrAnchor = entries.Count > 0 || File.Exists(_anchorFilePath);
            var (finalMeta, finalMetaErr) = TryReadVerifiedMetadataUnlocked(
                requirePresent: !_chainSigner.AllowUnchainedLegacyRecords && hasPersistedRecordsOrAnchor);
            if (finalMeta is not null)
            {
                _archiveStreamId = finalMeta.ArchiveStreamId;
                _currentPurgeGeneration = finalMeta.CurrentPurgeGeneration;
            }

            var (anchor, lastPurgedTicks, anchorErr) = TryReadVerifiedAnchorUnlocked(_archiveStreamId, _currentPurgeGeneration);
            if (anchorErr is null && finalMetaErr is null)
                _lastPurgedArchivedAtUtcTicks = lastPurgedTicks;

            if (!_chainSigner.AllowUnchainedLegacyRecords && entries.Any(e => !e.IsChained))
                _latchedIntegrityError ??= $"unchained record is not permitted under chain signer '{_chainSigner.AlgorithmId}'";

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

    private void RecoverInterruptedPurge(IReadOnlyList<NativeArchiveEntry> entries, SignedArchiveMetadata? verifiedMeta)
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
        var tempMeta = _metaFilePath + ".tmp";

        if (journal?.NewAnchor is { Sequence: > 0 } newAnchor && !string.IsNullOrWhiteSpace(newAnchor.ChainHash))
        {
            var isJournalTrusted = VerifyPurgeJournalUnlocked(journal, verifiedMeta);
            if (!isJournalTrusted)
            {
                // Block crash-recovery signing oracle: never mint a signed .anchor from an untrusted .purge-journal.
                _latchedIntegrityError = "purge journal signature or stream binding verification failed during recovery";
            }
            else
            {
                var firstChained = entries.FirstOrDefault(e => e.IsChained);
                var dataWasSwapped = firstChained is null || firstChained.Sequence == newAnchor.Sequence + 1;
                if (dataWasSwapped)
                {
                    var streamId = !string.IsNullOrWhiteSpace(journal.ArchiveStreamId) ? journal.ArchiveStreamId : _archiveStreamId;
                    var gen = journal.PurgeGeneration > 0 ? journal.PurgeGeneration : _currentPurgeGeneration + 1;
                    var anchorEnvelope = CreateSignedAnchorEnvelope(
                        streamId, gen, newAnchor.Sequence, newAnchor.ChainHash, journal.LastPurgedArchivedAtUtcTicks);

                    WriteDurableText(tempAnchor, JsonSerializer.Serialize(anchorEnvelope));
                    File.Move(tempAnchor, _anchorFilePath, overwrite: true);
                    WriteSignedMetadataAtomicallyUnlocked(streamId, gen);
                }
            }
        }
        else if (!_chainSigner.AllowUnchainedLegacyRecords)
        {
            _latchedIntegrityError = "malformed purge journal encountered during recovery";
        }

        DeleteIfExists(tempData);
        DeleteIfExists(tempAnchor);
        DeleteIfExists(tempMeta);
        DeleteIfExists(_purgeJournalPath);
    }

    private bool VerifyPurgeJournalUnlocked(PurgeJournal journal, SignedArchiveMetadata? verifiedMeta)
    {
        var requiresSigned = !_chainSigner.AllowUnchainedLegacyRecords || journal.JournalTag is not null;
        if (!requiresSigned)
            return true; // Legacy unkeyed journal compatibility under Sha256ArchiveChainSigner.

        if (string.IsNullOrWhiteSpace(journal.ArchiveStreamId) ||
            journal.PurgeGeneration <= 0 ||
            string.IsNullOrWhiteSpace(journal.JournalTag))
        {
            return false;
        }

        if (verifiedMeta is not null)
        {
            if (!string.Equals(journal.ArchiveStreamId, verifiedMeta.ArchiveStreamId, StringComparison.Ordinal))
                return false;

            if (journal.PurgeGeneration != verifiedMeta.CurrentPurgeGeneration &&
                journal.PurgeGeneration != verifiedMeta.CurrentPurgeGeneration + 1)
            {
                return false;
            }
        }
        else if (!_chainSigner.AllowUnchainedLegacyRecords)
        {
            return false;
        }

        var canonicalBytes = ArchiveChain.BuildCanonicalPurgeJournalPayloadBytes(
            journal.ArchiveStreamId,
            journal.PurgeGeneration,
            journal.NewAnchor.Sequence,
            journal.NewAnchor.ChainHash,
            journal.LastPurgedArchivedAtUtcTicks);
        return _chainSigner.VerifyLinkTag(canonicalBytes, journal.JournalTag);
    }

    private SignedAnchorEnvelope CreateSignedAnchorEnvelope(
        string archiveStreamId,
        long purgeGeneration,
        long sequence,
        string chainHash,
        long lastPurgedArchivedAtUtcTicks)
    {
        var payload = ArchiveChain.BuildCanonicalAnchorPayloadBytes(
            archiveStreamId, purgeGeneration, sequence, chainHash, lastPurgedArchivedAtUtcTicks);
        var tag = _chainSigner.ComputeLinkTag(payload);
        return new SignedAnchorEnvelope(sequence, chainHash, archiveStreamId, purgeGeneration, lastPurgedArchivedAtUtcTicks, tag);
    }

    private void EnsureMetadataPersistedUnlocked()
    {
        if (File.Exists(_metaFilePath))
            return;

        WriteSignedMetadataAtomicallyUnlocked(_archiveStreamId, _currentPurgeGeneration);
    }

    private void WriteSignedMetadataAtomicallyUnlocked(string archiveStreamId, long purgeGeneration)
    {
        var payload = ArchiveChain.BuildCanonicalMetadataPayloadBytes(archiveStreamId, purgeGeneration);
        var tag = _chainSigner.ComputeLinkTag(payload);
        var meta = new SignedArchiveMetadata(archiveStreamId, purgeGeneration, tag);
        var tempMeta = _metaFilePath + ".tmp";
        WriteDurableText(tempMeta, JsonSerializer.Serialize(meta));
        File.Move(tempMeta, _metaFilePath, overwrite: true);
    }

    private void EnsureIntegrityBeforeMutationUnlocked()
    {
        if (_latchedIntegrityError is not null)
            throw new ArchiveIntegrityException($"Archive integrity error prevents mutation: {_latchedIntegrityError}");

        var hasExistingData = (File.Exists(_archiveFilePath) && new FileInfo(_archiveFilePath).Length > 0) ||
                              File.Exists(_anchorFilePath);
        if (!hasExistingData)
            return;

        var (meta, metaErr) = TryReadVerifiedMetadataUnlocked(
            requirePresent: !_chainSigner.AllowUnchainedLegacyRecords && hasExistingData);
        if (metaErr is not null)
            throw new ArchiveIntegrityException($"Archive metadata verification failed: {metaErr}");

        var streamId = meta?.ArchiveStreamId ?? _archiveStreamId;
        var expectedGen = meta?.CurrentPurgeGeneration ?? _currentPurgeGeneration;
        var (_, _, anchorErr) = TryReadVerifiedAnchorUnlocked(streamId, expectedGen);
        if (anchorErr is not null)
            throw new ArchiveIntegrityException($"Archive anchor verification failed: {anchorErr}");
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

    private (SignedArchiveMetadata? Metadata, string? Error) TryReadVerifiedMetadataUnlocked(bool requirePresent)
    {
        if (!File.Exists(_metaFilePath))
            return requirePresent ? (null, "archive metadata file (.meta) is missing") : (null, null);

        SignedArchiveMetadata? meta;
        try
        {
            using var stream = new FileStream(_metaFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            meta = JsonSerializer.Deserialize<SignedArchiveMetadata>(reader.ReadToEnd());
        }
        catch (JsonException ex)
        {
            return (null, $"archive metadata file (.meta) is invalid JSON: {ex.Message}");
        }

        if (meta is null ||
            string.IsNullOrWhiteSpace(meta.ArchiveStreamId) ||
            meta.CurrentPurgeGeneration < 0 ||
            string.IsNullOrWhiteSpace(meta.MetaTag))
        {
            return (null, "archive metadata file (.meta) is missing required fields");
        }

        var payload = ArchiveChain.BuildCanonicalMetadataPayloadBytes(meta.ArchiveStreamId, meta.CurrentPurgeGeneration);
        if (!_chainSigner.VerifyLinkTag(payload, meta.MetaTag))
            return (null, "archive metadata signature verification failed");

        return (meta, null);
    }

    private (ChainPoint? Anchor, long LastPurgedTicks, string? Error) TryReadVerifiedAnchorUnlocked(
        string expectedStreamId,
        long expectedGeneration)
    {
        if (!File.Exists(_anchorFilePath))
        {
            if (expectedGeneration > 0)
                return (null, 0, "archive anchor file is missing after purge");
            return (null, 0, null);
        }

        SignedAnchorEnvelope? env;
        try
        {
            using var stream = new FileStream(_anchorFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            env = JsonSerializer.Deserialize<SignedAnchorEnvelope>(reader.ReadToEnd());
        }
        catch (JsonException ex)
        {
            return (null, 0, $"archive anchor file is invalid JSON: {ex.Message}");
        }

        if (env is null || env.Sequence <= 0 || string.IsNullOrWhiteSpace(env.ChainHash))
            return (null, 0, "archive anchor file is invalid");

        var requiresSigned = !_chainSigner.AllowUnchainedLegacyRecords || env.AnchorTag is not null;
        if (!requiresSigned)
            return (new ChainPoint(env.Sequence, env.ChainHash), env.LastPurgedArchivedAtUtcTicks, null);

        if (string.IsNullOrWhiteSpace(env.ArchiveStreamId) ||
            env.PurgeGeneration <= 0 ||
            string.IsNullOrWhiteSpace(env.AnchorTag))
        {
            return (null, 0, "archive anchor is unsigned or missing stream/generation binding");
        }

        if (!string.Equals(env.ArchiveStreamId, expectedStreamId, StringComparison.Ordinal))
            return (null, 0, "archive anchor stream ID mismatch: anchor belongs to a different archive");

        if (expectedGeneration > 0 && env.PurgeGeneration != expectedGeneration)
            return (null, 0, $"archive anchor generation mismatch: expected {expectedGeneration}, found {env.PurgeGeneration}");

        var payload = ArchiveChain.BuildCanonicalAnchorPayloadBytes(
            env.ArchiveStreamId,
            env.PurgeGeneration,
            env.Sequence,
            env.ChainHash,
            env.LastPurgedArchivedAtUtcTicks);

        if (!_chainSigner.VerifyLinkTag(payload, env.AnchorTag))
            return (null, 0, "archive anchor signature verification failed");

        return (new ChainPoint(env.Sequence, env.ChainHash), env.LastPurgedArchivedAtUtcTicks, null);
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

    private (IReadOnlyList<NativeArchiveEntry> Entries, ChainPoint? Anchor, string? IntegrityError) ReadSnapshotWithIntegrityUnlocked()
    {
        var entries = File.Exists(_archiveFilePath)
            ? ReadAllUnlocked()
            : Array.Empty<NativeArchiveEntry>();

        if (_latchedIntegrityError is not null)
            return (entries, null, _latchedIntegrityError);

        var hasPersistedData = entries.Count > 0 || File.Exists(_anchorFilePath);
        var (meta, metaErr) = TryReadVerifiedMetadataUnlocked(
            requirePresent: !_chainSigner.AllowUnchainedLegacyRecords && hasPersistedData);
        if (metaErr is not null)
            return (entries, null, metaErr);

        var streamId = meta?.ArchiveStreamId ?? _archiveStreamId;
        var expectedGen = meta?.CurrentPurgeGeneration ?? 0;
        var (anchor, _, anchorErr) = TryReadVerifiedAnchorUnlocked(streamId, expectedGen);
        if (anchorErr is not null)
            return (entries, null, anchorErr);

        return (entries, anchor, null);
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
