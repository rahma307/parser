using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class BoundedMemoryTests
{
    private static CanonicalEvent MakeValidEvent(string id, DateTimeOffset ts)
    {
        var source = new SourceProvenance("s1", "b1", "suricata", "7.0", "sha256:cfg", "span-a");
        return new CanonicalEvent(
            SchemaName: ContractVersions.CanonicalSchemaName,
            SchemaVersion: ContractVersions.CanonicalSchemaVersion,
            EventType: EventType.sensor_health,
            EventId: CanonicalEvent.BuildRetrySafeEventId(source, id, EventType.sensor_health),
            Identity: new EventIdentity("norm-1", "epoch-1", id),
            Source: source,
            Time: new EventTimestamps(ts, ts, ts),
            Correlation: new CorrelationMetadata(null, null, 0, "dom-1"),
            Network: new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            Payload: new SensorHealthPayload("healthy", 0, 0, null, null),
            Quality: new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>()),
            RawRecordRef: $"archive://s1/2026/11/30/{id}",
            RawRecordHash: $"sha256:{id}");
    }

    [Fact]
    public void IdempotentEventStore_EvictsOldestWhenMaxEntriesExceeded()
    {
        var store = new IdempotentEventStore(maxEntries: 3);
        var t0 = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

        for (var i = 1; i <= 5; i++)
            store.Ingest(MakeValidEvent($"ev-{i}", t0.AddSeconds(i)));

        Assert.Equal(3, store.Count);
        Assert.Equal(2, store.EvictedCount);
        Assert.Equal(["ev-3", "ev-4", "ev-5"], store.GetAll().Select(e => e.Identity.SourceRecordId).ToArray());
    }

    [Fact]
    public void Pipeline_CapsInMemoryQuarantine_AndInvokesExternalSink()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var sinkRecords = new List<QuarantinedRecord>();
        var pipeline = new CanonicalNormalizationPipeline(
            archive,
            new IdempotentEventStore(),
            [new ZeekConnAdapter()],
            maxQuarantineRecords: 2,
            onQuarantined: sinkRecords.Add);

        for (var i = 1; i <= 4; i++)
        {
            var bad = archive.Append("""{"unknown_shape":true}""", "s1", "b1", "unknown-sensor", "1.0", "h", "p1");
            Assert.False(pipeline.TryProcessArchiveEntry(bad, out _));
        }

        Assert.Equal(4, pipeline.TotalQuarantinedCount);
        Assert.Equal(2, pipeline.QuarantineDroppedCount);
        Assert.Equal(2, pipeline.Quarantine.Count);
        Assert.Equal(4, sinkRecords.Count);
    }
}
