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
    private readonly ConcurrentDictionary<string, CanonicalEvent> _eventsById = new(StringComparer.Ordinal);
    private long _duplicateRetriesDropped;
    private long _conflictsDetected;

    public long DuplicateRetriesDropped => Interlocked.Read(ref _duplicateRetriesDropped);

    /// <summary>
    /// Total number of conflicting <see cref="Ingest"/> attempts (same EventId with a different RawRecordHash),
    /// rather than the count of distinct EventIds that experienced conflicts.
    /// </summary>
    public long ConflictsDetected => Interlocked.Read(ref _conflictsDetected);

    public (bool Inserted, CanonicalEvent Event) Ingest(CanonicalEvent canonicalEvent)
    {
        ContractValidator.Validate(canonicalEvent);

        while (true)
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
                    Interlocked.Increment(ref _duplicateRetriesDropped);
                    return (false, existing);
                }

                Interlocked.Increment(ref _conflictsDetected);
                throw new EventConflictException(
                    canonicalEvent.EventId,
                    existing.RawRecordHash,
                    canonicalEvent.RawRecordHash,
                    existing.RawRecordRef,
                    canonicalEvent.RawRecordRef);
            }

            if (_eventsById.TryAdd(canonicalEvent.EventId, canonicalEvent))
                return (true, canonicalEvent);
        }
    }

    public IReadOnlyList<CanonicalEvent> GetAll() =>
        _eventsById.Values.OrderBy(e => e.Time.EventTime).ToList();
}
