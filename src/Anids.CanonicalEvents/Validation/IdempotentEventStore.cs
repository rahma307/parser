using System.Collections.Concurrent;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Validation;

/// <summary>
/// Raised when an incoming canonical event collides on <see cref="EventId"/> with a previously
/// stored event whose <see cref="CanonicalEvent.RawRecordHash"/> differs.
/// </summary>
public sealed class EventConflictException : Exception
{
    public string EventId { get; }
    public string ExistingRawRecordHash { get; }
    public string IncomingRawRecordHash { get; }
    public string ExistingRawRecordRef { get; }
    public string IncomingRawRecordRef { get; }

    public EventConflictException(
        string eventId,
        string existingRawRecordHash,
        string incomingRawRecordHash,
        string existingRawRecordRef,
        string incomingRawRecordRef)
        : base($"EventId conflict for '{eventId}': existing hash '{existingRawRecordHash}' (ref '{existingRawRecordRef}') differs from incoming hash '{incomingRawRecordHash}' (ref '{incomingRawRecordRef}').")
    {
        EventId = eventId;
        ExistingRawRecordHash = existingRawRecordHash;
        IncomingRawRecordHash = incomingRawRecordHash;
        ExistingRawRecordRef = existingRawRecordRef;
        IncomingRawRecordRef = incomingRawRecordRef;
    }
}

public sealed class IdempotentEventStore
{
    public const int DefaultMaxEntries = 100_000;

    private readonly object _lock = new();
    private readonly int _maxEntries;
    private readonly Dictionary<string, CanonicalEvent> _eventsById = new(StringComparer.Ordinal);
    private readonly Queue<string> _insertionOrder = new();
    private long _duplicateRetriesDropped;
    private long _conflictsDetected;
    private long _evictedCount;

    public IdempotentEventStore(int maxEntries = DefaultMaxEntries)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxEntries, 0);
        _maxEntries = maxEntries;
    }

    public int MaxEntries => _maxEntries;

    public int Count
    {
        get { lock (_lock) return _eventsById.Count; }
    }

    public long DuplicateRetriesDropped
    {
        get { lock (_lock) return _duplicateRetriesDropped; }
    }

    /// <summary>
    /// Total number of conflicting <see cref="Ingest"/> attempts (same EventId with a different RawRecordHash),
    /// rather than the count of distinct EventIds that experienced conflicts.
    /// </summary>
    public long ConflictsDetected
    {
        get { lock (_lock) return _conflictsDetected; }
    }

    public long EvictedCount
    {
        get { lock (_lock) return _evictedCount; }
    }

    public (bool Inserted, CanonicalEvent Event) Ingest(CanonicalEvent canonicalEvent)
    {
        ContractValidator.Validate(canonicalEvent);

        lock (_lock)
        {
            if (_eventsById.TryGetValue(canonicalEvent.EventId, out var existing))
            {
                if (string.IsNullOrWhiteSpace(existing.RawRecordHash) ||
                    string.IsNullOrWhiteSpace(canonicalEvent.RawRecordHash))
                {
                    throw new ContractValidationException("raw_record_hash must be non-empty before deduplication.");
                }

                if (string.Equals(existing.RawRecordHash, canonicalEvent.RawRecordHash, StringComparison.Ordinal))
                {
                    _duplicateRetriesDropped++;
                    return (false, existing);
                }

                _conflictsDetected++;
                throw new EventConflictException(
                    canonicalEvent.EventId,
                    existing.RawRecordHash,
                    canonicalEvent.RawRecordHash,
                    existing.RawRecordRef,
                    canonicalEvent.RawRecordRef);
            }

            while (_eventsById.Count >= _maxEntries && _insertionOrder.Count > 0)
            {
                var oldestId = _insertionOrder.Dequeue();
                if (_eventsById.Remove(oldestId))
                    _evictedCount++;
            }

            _eventsById[canonicalEvent.EventId] = canonicalEvent;
            _insertionOrder.Enqueue(canonicalEvent.EventId);
            return (true, canonicalEvent);
        }
    }

    public IReadOnlyList<CanonicalEvent> GetAll()
    {
        lock (_lock)
        {
            return _eventsById.Values.OrderBy(e => e.Time.EventTime).ToList();
        }
    }
}
