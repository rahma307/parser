using System.Collections.Concurrent;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Validation;

public sealed class IdempotentEventStore
{
    private readonly ConcurrentDictionary<string, CanonicalEvent> _eventsById = new(StringComparer.Ordinal);
    private long _duplicateRetriesDropped;

    public long DuplicateRetriesDropped => Interlocked.Read(ref _duplicateRetriesDropped);

    public (bool Inserted, CanonicalEvent Event) Ingest(CanonicalEvent canonicalEvent)
    {
        ContractValidator.Validate(canonicalEvent);

        if (_eventsById.TryAdd(canonicalEvent.EventId, canonicalEvent))
            return (true, canonicalEvent);

        Interlocked.Increment(ref _duplicateRetriesDropped);
        return (false, _eventsById[canonicalEvent.EventId]);
    }

    public IReadOnlyList<CanonicalEvent> GetAll() =>
        _eventsById.Values.OrderBy(e => e.Time.EventTime).ToList();
}
