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

    /// <summary>Strict version: throws on any bad record (unchanged behaviour).</summary>
    public (bool Inserted, CanonicalEvent Event) ProcessArchiveEntry(
        NativeArchiveEntry entry,
        DateTimeOffset? ingestTimeUtc = null)
    {
        var adapter = _adapters.FirstOrDefault(a => a.CanHandle(entry))
            ?? throw new NotSupportedException($"No adapter registered for sensor product '{entry.SensorProduct}'.");

        var canonical = adapter.Normalize(
            entry, _producerId, _producerEpoch, _communityIdSeed, ingestTimeUtc ?? DateTimeOffset.UtcNow);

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
        catch (Exception ex) when (ex is FormatException or KeyNotFoundException or InvalidOperationException
                                       or JsonException or NotSupportedException or ArgumentException
                                       or OverflowException or ContractValidationException or EventConflictException)
        {
            lock (_quarantineLock)
            {
                _quarantine.Add(new QuarantinedRecord(
                    entry.RawRecordRef, entry.SensorProduct, ex.GetType().Name, ex.Message, DateTimeOffset.UtcNow));
            }
            result = default;
            return false;
        }
    }

    /// <summary>Replays the whole archive; bad records go to <see cref="Quarantine"/> and replay continues.</summary>
    public IReadOnlyList<CanonicalEvent> ReplayArchive(DateTimeOffset? replayIngestTimeUtc = null, string actorRole = "admin")
    {
        var results = new List<CanonicalEvent>();
        foreach (var entry in _archive.ReplayAll(actorRole))
        {
            if (TryProcessArchiveEntry(entry, out var r, replayIngestTimeUtc))
                results.Add(r.Event);
        }
        return results;
    }
}
