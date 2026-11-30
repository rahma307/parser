//using Anids.CanonicalEvents.Contracts;
//using Anids.CanonicalEvents.Layer1;
//using Anids.CanonicalEvents.Validation;

//namespace Anids.CanonicalEvents.Adapters;

//public sealed class CanonicalNormalizationPipeline
//{
//    private readonly INativeArchive _archive;
//    private readonly IdempotentEventStore _store;
//    private readonly IReadOnlyList<ISensorAdapter> _adapters;
//    private readonly string _producerId;
//    private readonly string _producerEpoch;
//    private readonly ushort _communityIdSeed;
//    private readonly Action<CanonicalEvent>? _validateEvent;

//    public CanonicalNormalizationPipeline(
//        INativeArchive archive,
//        IdempotentEventStore store,
//        IEnumerable<ISensorAdapter> adapters,
//        string producerId = "anids-normalizer-01",
//        string producerEpoch = "epoch-1",
//        ushort communityIdSeed = 0,
//        Action<CanonicalEvent>? validateEvent = null)
//    {
//        _archive = archive;
//        _store = store;
//        _adapters = adapters.ToList();
//        _producerId = producerId;
//        _producerEpoch = producerEpoch;
//        _communityIdSeed = communityIdSeed;
//        _validateEvent = validateEvent;
//    }

//    public (bool Inserted, CanonicalEvent Event) ProcessArchiveEntry(
//        NativeArchiveEntry entry,
//        DateTimeOffset? ingestTimeUtc = null)
//    {
//        var adapter = _adapters.FirstOrDefault(a => a.CanHandle(entry))
//            ?? throw new NotSupportedException($"No adapter registered for sensor product '{entry.SensorProduct}'.");

//        var canonical = adapter.Normalize(
//            entry, _producerId, _producerEpoch, _communityIdSeed, ingestTimeUtc ?? DateTimeOffset.UtcNow);

//        _validateEvent?.Invoke(canonical);

//        return _store.Ingest(canonical);
//    }

//    public IReadOnlyList<CanonicalEvent> ReplayArchive(DateTimeOffset? replayIngestTimeUtc = null, string actorRole = "admin")
//    {
//        var results = new List<CanonicalEvent>();
//        foreach (var entry in _archive.ReplayAll(actorRole))
//        {
//            var (_, ev) = ProcessArchiveEntry(entry, replayIngestTimeUtc);
//            results.Add(ev);
//        }
//        return results;
//    }
//}
using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;

namespace Anids.CanonicalEvents.Adapters;

/// <summary>A native record that could not be normalized (maps to the PDF's parser_error semantics).</summary>
public sealed record QuarantinedRecord(
    string RawRecordRef,
    string SensorProduct,
    string ErrorType,
    string Reason,
    DateTimeOffset QuarantinedAtUtc);

public sealed class CanonicalNormalizationPipeline
{
    private readonly INativeArchive _archive;
    private readonly IdempotentEventStore _store;
    private readonly IReadOnlyList<ISensorAdapter> _adapters;
    private readonly string _producerId;
    private readonly string _producerEpoch;
    private readonly ushort _communityIdSeed;
    private readonly Action<CanonicalEvent>? _validateEvent;
    private readonly List<QuarantinedRecord> _quarantine = new();
    private readonly object _quarantineLock = new();

    public CanonicalNormalizationPipeline(
        INativeArchive archive,
        IdempotentEventStore store,
        IEnumerable<ISensorAdapter> adapters,
        string producerId = "anids-normalizer-01",
        string producerEpoch = "epoch-1",
        ushort communityIdSeed = 0,
        Action<CanonicalEvent>? validateEvent = null)
    {
        _archive = archive;
        _store = store;
        _adapters = adapters.ToList();
        _producerId = producerId;
        _producerEpoch = producerEpoch;
        _communityIdSeed = communityIdSeed;
        _validateEvent = validateEvent;
    }

    /// <summary>Records that failed parsing/validation during replay or TryProcess; never silently dropped.</summary>
    public IReadOnlyList<QuarantinedRecord> Quarantine
    {
        get { lock (_quarantineLock) return _quarantine.ToList(); }
    }

    /// <summary>Strict version: verifies content integrity and throws on any bad record.</summary>
    public (bool Inserted, CanonicalEvent Event) ProcessArchiveEntry(
        NativeArchiveEntry entry,
        DateTimeOffset? ingestTimeUtc = null)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!entry.VerifyIntegrity())
        {
            throw new ArchiveIntegrityException(
                $"Archive record '{entry.RawRecordRef}' content does not match its content hash.",
                entry.RawRecordRef);
        }

        using var doc = entry.ParsePayload();
        var root = doc.RootElement;

        ISensorAdapter? adapter = null;
        List<string>? ambiguousAdapters = null;
        foreach (var candidate in _adapters)
        {
            if (!candidate.CanHandle(entry, root))
                continue;

            if (adapter is null)
            {
                adapter = candidate;
            }
            else
            {
                ambiguousAdapters ??= [adapter.GetType().Name];
                ambiguousAdapters.Add(candidate.GetType().Name);
            }
        }

        if (adapter is null)
            throw new NotSupportedException($"No adapter registered for sensor product '{entry.SensorProduct}'.");

        if (ambiguousAdapters is not null)
        {
            throw new InvalidOperationException(
                $"Ambiguous adapter match for record '{entry.RawRecordRef}' (sensor product '{entry.SensorProduct}'): {string.Join(", ", ambiguousAdapters)}.");
        }

        var canonical = adapter.Normalize(
            entry, root, _producerId, _producerEpoch, _communityIdSeed, ingestTimeUtc ?? DateTimeOffset.UtcNow);

        _validateEvent?.Invoke(canonical);

        return _store.Ingest(canonical);
    }

    /// <summary>Tolerant version: a bad record is quarantined instead of aborting the caller.</summary>
    public bool TryProcessArchiveEntry(
        NativeArchiveEntry entry,
        out (bool Inserted, CanonicalEvent Event) result,
        DateTimeOffset? ingestTimeUtc = null)
    {
        try
        {
            result = ProcessArchiveEntry(entry, ingestTimeUtc);
            return true;
        }
        catch (Exception ex) when (!IsFatalException(ex))
        {
            QuarantineRecord(entry, ex.GetType().Name, ex.Message);
            result = default;
            return false;
        }
    }

    private static bool IsFatalException(Exception ex) =>
        ex is OutOfMemoryException
            or StackOverflowException
            or ThreadAbortException
            or AccessViolationException
            or AppDomainUnloadedException
            or BadImageFormatException
            or CannotUnloadAppDomainException;

    /// <summary>Replays the whole archive after preflight verification; content-only failures go to <see cref="Quarantine"/>.</summary>
    public IReadOnlyList<CanonicalEvent> ReplayArchive(DateTimeOffset? replayIngestTimeUtc = null) =>
        ReplayArchive(replayIngestTimeUtc, expectedHead: null);

    /// <summary>Replays the whole archive after verifying chain continuity and optional terminal <paramref name="expectedHead"/>.</summary>
    public IReadOnlyList<CanonicalEvent> ReplayArchive(
        DateTimeOffset? replayIngestTimeUtc,
        ChainPoint? expectedHead)
    {
        if (_archive is not IVerifiedNativeArchive verifiedArchive)
        {
            throw new NotSupportedException(
                $"Archive type '{_archive.GetType().FullName}' does not implement {nameof(IVerifiedNativeArchive)} required for verified replay.");
        }

        var snapshot = verifiedArchive.ReplayVerifiedSnapshot(expectedHead);
        var verification = snapshot.Verification;
        if (!verification.ChainResult.IsValid)
        {
            throw new ArchiveIntegrityException(
                $"Archive integrity verification failed before replay: {verification.ChainResult.Error}",
                verification.ChainResult.BrokenAtRef);
        }

        var results = new List<CanonicalEvent>();
        for (var i = 0; i < snapshot.Entries.Count; i++)
        {
            var entry = snapshot.Entries[i];
            if (verification.CorruptedContentIndices.Contains(i))
            {
                QuarantineRecord(
                    entry,
                    nameof(ArchiveIntegrityException),
                    "Archive record content does not match its content hash.");
                continue;
            }

            if (TryProcessArchiveEntry(entry, out var r, replayIngestTimeUtc))
                results.Add(r.Event);
        }
        return results;
    }

    private void QuarantineRecord(NativeArchiveEntry entry, string errorType, string reason)
    {
        lock (_quarantineLock)
        {
            _quarantine.Add(new QuarantinedRecord(
                entry.RawRecordRef, entry.SensorProduct, errorType, reason, DateTimeOffset.UtcNow));
        }
    }
}
