using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class PipelineResilienceTests
{
    private static ISensorAdapter[] AllAdapters() =>
    [
        new EarlyFlowSnapshotAdapter(),
        new ZeekConnAdapter(),
        new SuricataEveFlowAdapter(),
        new SuricataEveAlertAdapter(),
        new DnsTransactionAdapter(),
        new TlsObservationAdapter(),
        new SensorHealthAdapter(),
        new EndpointTelemetryAdapter()
    ];

    [Fact]
    public void ReplayArchive_QuarantinesNullProtoNullReferenceException_AndContinuesProcessing()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // Suricata flow with JSON null in "proto" triggers NullReferenceException inside adapter.
        var badFlow = archive.Append(
            """{"timestamp":"2026-11-29T10:10:00Z","flow_id":101,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":null,"flow":{"age":1.0}}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a");

        // Subsequent valid record must still be normalized and stored.
        var goodStats = archive.Append(
            """{"timestamp":"2026-11-29T10:10:01Z","event_type":"stats","stats":{"capture":{"kernel_drops":0}}}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        var replayed = pipeline.ReplayArchive();

        var ok = Assert.Single(replayed);
        Assert.Equal(goodStats.RawRecordRef, ok.RawRecordRef);
        Assert.Single(store.GetAll());

        var quarantined = Assert.Single(pipeline.Quarantine);
        Assert.Equal(badFlow.RawRecordRef, quarantined.RawRecordRef);
        Assert.Equal(nameof(NullReferenceException), quarantined.ErrorType);
    }

    [Fact]
    public void ReplayArchive_QuarantinesMalformedJson_AndContinuesProcessing()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var badJson = archive.Append("{broken-json", "suri-01", "b1", "suricata", "8.0.0", "h", "span-a");
        var goodStats = archive.Append(
            """{"timestamp":"2026-11-29T10:10:01Z","event_type":"stats","stats":{"capture":{"kernel_drops":0}}}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        var replayed = pipeline.ReplayArchive();

        var ok = Assert.Single(replayed);
        Assert.Equal(goodStats.RawRecordRef, ok.RawRecordRef);
        var quarantined = Assert.Single(pipeline.Quarantine);
        Assert.Equal(badJson.RawRecordRef, quarantined.RawRecordRef);
        Assert.Contains("Json", quarantined.ErrorType, StringComparison.Ordinal);
    }

    [Fact]
    public void TryProcessArchiveEntry_QuarantinesNonFatalExceptions_ButNeverSwallowsFatalExceptions()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var nonFatalEntry = archive.Append("""{"kind":"nonfatal"}""", "s1", "b1", "custom", "1.0", "h", "span-a");
        var fatalEntry = archive.Append("""{"kind":"fatal"}""", "s1", "b1", "custom", "1.0", "h", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, [new ThrowingAdapter()]);

        Assert.False(pipeline.TryProcessArchiveEntry(nonFatalEntry, out _));
        var q = Assert.Single(pipeline.Quarantine);
        Assert.Equal(nameof(IndexOutOfRangeException), q.ErrorType);

        Assert.Throws<OutOfMemoryException>(() => pipeline.TryProcessArchiveEntry(fatalEntry, out _));
    }

    [Fact]
    public void ProcessArchiveEntry_UsesParsedJsonElementOverloads_AndSupportsLegacyAdapters()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append("""{"timestamp":"2026-11-29T10:10:00Z","val":1}""", "s1", "b1", "custom", "1.0", "h", "span-a");

        var trackingAdapter = new ParsedOverloadTrackingAdapter();
        var pipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), [trackingAdapter]);
        pipeline.ProcessArchiveEntry(entry);

        Assert.Equal(1, trackingAdapter.ParsedCanHandleCalls);
        Assert.Equal(1, trackingAdapter.ParsedNormalizeCalls);
        Assert.Equal(0, trackingAdapter.RawCanHandleCalls);
        Assert.Equal(0, trackingAdapter.RawNormalizeCalls);

        // Legacy custom adapter implementing only the original 2 ISensorAdapter methods remains compatible.
        var legacyAdapter = new LegacyTwoMethodAdapter();
        var legacyPipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), [legacyAdapter]);
        legacyPipeline.ProcessArchiveEntry(entry);

        Assert.Equal(1, legacyAdapter.CanHandleCalls);
        Assert.Equal(1, legacyAdapter.NormalizeCalls);
    }

    private sealed class ThrowingAdapter : ISensorAdapter
    {
        public bool CanHandle(NativeArchiveEntry entry) => true;

        public CanonicalEvent Normalize(NativeArchiveEntry entry, string producerId, string producerEpoch, ushort communityIdSeed, DateTimeOffset ingestTimeUtc)
        {
            if (entry.RawJson.Contains("fatal", StringComparison.Ordinal) && !entry.RawJson.Contains("nonfatal", StringComparison.Ordinal))
                throw new OutOfMemoryException("Simulated fatal OOM");
            throw new IndexOutOfRangeException("Simulated non-fatal adapter bug");
        }
    }

    private sealed class ParsedOverloadTrackingAdapter : ISensorAdapter
    {
        public int RawCanHandleCalls;
        public int RawNormalizeCalls;
        public int ParsedCanHandleCalls;
        public int ParsedNormalizeCalls;

        public bool CanHandle(NativeArchiveEntry entry) { RawCanHandleCalls++; return true; }
        public bool CanHandle(NativeArchiveEntry entry, JsonElement parsedRoot) { ParsedCanHandleCalls++; return parsedRoot.ValueKind == JsonValueKind.Object; }

        public CanonicalEvent Normalize(NativeArchiveEntry entry, string producerId, string producerEpoch, ushort communityIdSeed, DateTimeOffset ingestTimeUtc)
        {
            RawNormalizeCalls++;
            using var doc = entry.ParsePayload();
            return Normalize(entry, doc.RootElement, producerId, producerEpoch, communityIdSeed, ingestTimeUtc);
        }

        public CanonicalEvent Normalize(NativeArchiveEntry entry, JsonElement parsedRoot, string producerId, string producerEpoch, ushort communityIdSeed, DateTimeOffset ingestTimeUtc)
        {
            ParsedNormalizeCalls++;
            var t = DateTimeOffset.Parse("2026-11-29T10:10:00Z");
            var src = new SourceProvenance(entry.SensorId, entry.SensorEpoch, entry.SensorProduct, entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);
            var id = CanonicalEvent.BuildRetrySafeEventId(src, "r1", EventType.sensor_health);
            return new CanonicalEvent(
                ContractVersions.CanonicalSchemaName, ContractVersions.CanonicalSchemaVersion, EventType.sensor_health,
                id, new EventIdentity(producerId, producerEpoch, "r1"), src, new EventTimestamps(t, t, ingestTimeUtc),
                new CorrelationMetadata(null, null, communityIdSeed, entry.ObservationPoint),
                new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
                new SensorHealthPayload("healthy", 0, 0, null, "h1"),
                new ObservationQuality(false, false, null, "h1", new Dictionary<string, MissingReason>()),
                entry.RawRecordRef, entry.RawRecordHash);
        }
    }

    private sealed class LegacyTwoMethodAdapter : ISensorAdapter
    {
        public int CanHandleCalls;
        public int NormalizeCalls;

        public bool CanHandle(NativeArchiveEntry entry) { CanHandleCalls++; return true; }

        public CanonicalEvent Normalize(NativeArchiveEntry entry, string producerId, string producerEpoch, ushort communityIdSeed, DateTimeOffset ingestTimeUtc)
        {
            NormalizeCalls++;
            var t = DateTimeOffset.Parse("2026-11-29T10:10:00Z");
            var src = new SourceProvenance(entry.SensorId, entry.SensorEpoch, entry.SensorProduct, entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);
            var id = CanonicalEvent.BuildRetrySafeEventId(src, "r1", EventType.sensor_health);
            return new CanonicalEvent(
                ContractVersions.CanonicalSchemaName, ContractVersions.CanonicalSchemaVersion, EventType.sensor_health,
                id, new EventIdentity(producerId, producerEpoch, "r1"), src, new EventTimestamps(t, t, ingestTimeUtc),
                new CorrelationMetadata(null, null, communityIdSeed, entry.ObservationPoint),
                new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
                new SensorHealthPayload("healthy", 0, 0, null, "h1"),
                new ObservationQuality(false, false, null, "h1", new Dictionary<string, MissingReason>()),
                entry.RawRecordRef, entry.RawRecordHash);
        }
    }
}
