//using System.Collections.Concurrent;
//using System.Security.Cryptography;
//using System.Text;

//namespace Anids.CanonicalEvents.Layer1;

///// <summary>
///// Append-only in-memory Layer 1 archive supporting lossless retention,
///// access control, retention pruning, and historical replay/reprocessing.
///// </summary>
//public sealed class InMemoryNativeArchive : INativeArchive
//{
//    private readonly ConcurrentDictionary<string, NativeArchiveEntry> _entries = new();
//    private readonly List<NativeArchiveEntry> _orderedLog = new();
//    private readonly object _lock = new();
//    private readonly RetentionPolicy _retentionPolicy;
//    private readonly IArchiveAccessPolicy _accessPolicy;
//    private long _sequence;

//    public InMemoryNativeArchive(
//        RetentionPolicy? retentionPolicy = null,
//        IArchiveAccessPolicy? accessPolicy = null)
//    {
//        _retentionPolicy = retentionPolicy ?? new RetentionPolicy(TimeSpan.FromDays(30));
//        _accessPolicy = accessPolicy ?? new RoleBasedArchiveAccessPolicy();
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

//        lock (_lock)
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

//            _entries[rawRef] = entry;
//            _orderedLog.Add(entry);
//            return entry;
//        }
//    }

//    public NativeArchiveEntry? GetByRef(string rawRecordRef, string actorRole = "admin")
//    {
//        EnsureAuthorized(actorRole, ArchiveOperation.Read);
//        return _entries.TryGetValue(rawRecordRef, out var entry) ? entry : null;
//    }

//    public IReadOnlyList<NativeArchiveEntry> ReplayAll(string actorRole = "admin")
//    {
//        EnsureAuthorized(actorRole, ArchiveOperation.Replay);
//        lock (_lock)
//        {
//            return _orderedLog.ToList();
//        }
//    }

//    public int PurgeExpired(DateTimeOffset nowUtc, string actorRole = "admin")
//    {
//        EnsureAuthorized(actorRole, ArchiveOperation.Purge);
//        lock (_lock)
//        {
//            var expired = _orderedLog.Where(e => _retentionPolicy.IsExpired(e, nowUtc)).ToList();
//            foreach (var item in expired)
//            {
//                _orderedLog.Remove(item);
//                _entries.TryRemove(item.RawRecordRef, out _);
//            }
//            return expired.Count;
//        }
//    }

//    private void EnsureAuthorized(string actorRole, ArchiveOperation operation)
//    {
//        if (!_accessPolicy.IsAuthorized(actorRole, operation))
//            throw new UnauthorizedAccessException($"Role '{actorRole}' is not authorized for archive operation '{operation}'.");
//    }
//}
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Anids.CanonicalEvents.Layer1;

/// <summary>
/// Authenticated store entry point for the append-only in-memory Layer 1 archive.
/// Consumers access archive operations exclusively via scoped sessions opened with a verified <see cref="ArchiveToken"/>.
/// </summary>
public sealed class InMemoryNativeArchive : IArchiveStore
{
    private static readonly RoleBasedArchiveAccessPolicy AccessPolicy = new();

    private readonly IArchiveAuthenticator _authenticator;
    private readonly Engine _engine;

    public InMemoryNativeArchive(
        IArchiveAuthenticator authenticator,
        RetentionPolicy? retentionPolicy = null,
        IArchiveChainSigner? chainSigner = null)
    {
        ArgumentNullException.ThrowIfNull(authenticator);
        _authenticator = authenticator;
        _engine = new Engine(
            retentionPolicy ?? new RetentionPolicy(TimeSpan.FromDays(30)),
            chainSigner ?? Sha256ArchiveChainSigner.Instance);
    }

    public IVerifiedNativeArchive OpenSession(ArchiveToken token)
    {
        _authenticator.Authenticate(token);
        return new AuthenticatedArchiveSession(_engine, token, _authenticator, AccessPolicy);
    }

    private sealed class Engine(RetentionPolicy retentionPolicy, IArchiveChainSigner chainSigner) : IArchiveEngine
    {
        private readonly ConcurrentDictionary<string, NativeArchiveEntry> _entries = new();
        private readonly List<NativeArchiveEntry> _orderedLog = new();
        private readonly object _lock = new();
        private long _sequence;
        private string _headHash = ArchiveChain.Genesis;
        private ChainPoint? _anchor;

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

            lock (_lock)
            {
                _sequence++;
                var rawRef = ArchiveChain.FormatRawRecordRef(sensorId, now, _sequence);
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

                var sealedEntry = ArchiveChain.Seal(entry, _sequence, _headHash, chainSigner);
                _headHash = sealedEntry.ChainHash!;

                _entries[rawRef] = sealedEntry;
                _orderedLog.Add(sealedEntry);
                return sealedEntry;
            }
        }

        public NativeArchiveEntry? GetByRef(string rawRecordRef) =>
            _entries.TryGetValue(rawRecordRef, out var entry) ? entry : null;

        public ArchiveReplaySnapshot ReplayVerifiedSnapshot(ChainPoint? expectedHead)
        {
            lock (_lock)
            {
                var entries = _orderedLog.ToList();
                var verification = ArchiveChain.VerifyForReplay(entries, _anchor, expectedHead, chainSigner);
                return new ArchiveReplaySnapshot(entries, verification);
            }
        }

        public IReadOnlyList<NativeArchiveEntry> ReplayAll(ChainPoint? expectedHead)
        {
            var snapshot = ReplayVerifiedSnapshot(expectedHead);
            ArchiveChain.ThrowIfStrictReplayInvalid(snapshot);
            return snapshot.Entries;
        }

        public IEnumerable<NativeArchiveEntry> StreamAll()
        {
            lock (_lock)
            {
                return _orderedLog.ToList();
            }
        }

        public int PurgeExpired(DateTimeOffset nowUtc)
        {
            lock (_lock)
            {
                var prefix = _orderedLog.TakeWhile(e => retentionPolicy.IsExpired(e, nowUtc)).ToList();
                if (prefix.Count == 0)
                    return 0;

                var lastChained = prefix.LastOrDefault(e => e.IsChained);
                if (lastChained is not null)
                    _anchor = new ChainPoint(lastChained.Sequence, lastChained.ChainHash!);

                foreach (var item in prefix)
                    _entries.TryRemove(item.RawRecordRef, out _);
                _orderedLog.RemoveRange(0, prefix.Count);
                return prefix.Count;
            }
        }

        public ChainPoint? GetChainHead()
        {
            lock (_lock)
            {
                return _headHash == ArchiveChain.Genesis ? null : new ChainPoint(_sequence, _headHash);
            }
        }

        public ChainVerificationResult VerifyChain(ChainPoint? expectedHead)
        {
            lock (_lock)
            {
                return ArchiveChain.Verify(_orderedLog.ToList(), _anchor, expectedHead, chainSigner);
            }
        }
    }
}