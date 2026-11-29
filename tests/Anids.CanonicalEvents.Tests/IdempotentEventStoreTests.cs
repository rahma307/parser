using System.Collections.Concurrent;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class IdempotentEventStoreTests
{
    private static CanonicalEvent MakeEvent(
        string sourceRecordKey,
        string? rawRecordHash,
        string rawRecordRef = "archive://sensor-01/2026/11/24/record-000001")
    {
        var t = DateTimeOffset.Parse("2026-11-24T00:42:10Z");
        var source = new SourceProvenance("sensor-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordKey, EventType.sensor_health);
        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.sensor_health,
            eventId,
            new EventIdentity("anids-normalizer-01", "epoch-1", sourceRecordKey),
            source,
            new EventTimestamps(t, t, t),
            new CorrelationMetadata(null, null, 0, "span-a"),
            new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            new SensorHealthPayload("healthy", 0, 0, 0.1, "health-1"),
            new ObservationQuality(false, false, null, "health-1", new Dictionary<string, MissingReason>()),
            rawRecordRef,
            rawRecordHash!
        );
    }

    [Fact]
    public void Ingest_NewEventId_InsertsNormally()
    {
        var store = new IdempotentEventStore();
        var recordA = MakeEvent("123", "sha256:abc");

        var (inserted, stored) = store.Ingest(recordA);

        Assert.True(inserted);
        Assert.Equal(recordA, stored);
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Single(store.GetAll());
        Assert.Equal(recordA, store.GetAll()[0]);
    }

    [Fact]
    public void Ingest_SameEventIdAndSameHash_TreatsAsDuplicateRetry()
    {
        var store = new IdempotentEventStore();
        var recordA = MakeEvent("123", "sha256:abc", "archive://sensor-01/2026/11/24/record-000001");
        var retryA = MakeEvent("123", "sha256:abc", "archive://sensor-01/2026/11/24/record-000001");

        var (firstInserted, firstStored) = store.Ingest(recordA);
        var (retryInserted, retryStored) = store.Ingest(retryA);

        Assert.True(firstInserted);
        Assert.False(retryInserted);
        Assert.Equal(firstStored, retryStored);
        Assert.Equal(1, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Single(store.GetAll());
        Assert.Equal("sha256:abc", store.GetAll()[0].RawRecordHash);
    }

    [Fact]
    public void Ingest_SameEventIdAndDifferentHash_ThrowsConflictAndPreservesOriginal()
    {
        var store = new IdempotentEventStore();
        var recordA = MakeEvent("123", "sha256:abc", "archive://sensor-01/2026/11/24/record-000001");
        var recordB = MakeEvent("123", "sha256:xyz", "archive://sensor-01/2026/11/24/record-000002");

        store.Ingest(recordA);
        var ex = Assert.Throws<EventConflictException>(() => store.Ingest(recordB));

        Assert.Equal(recordA.EventId, ex.EventId);
        Assert.Equal("sha256:abc", ex.ExistingRawRecordHash);
        Assert.Equal("sha256:xyz", ex.IncomingRawRecordHash);
        Assert.Equal("archive://sensor-01/2026/11/24/record-000001", ex.ExistingRawRecordRef);
        Assert.Equal("archive://sensor-01/2026/11/24/record-000002", ex.IncomingRawRecordRef);
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Equal(1, store.ConflictsDetected);

        var all = store.GetAll();
        Assert.Single(all);
        Assert.Equal("sha256:abc", all[0].RawRecordHash);
        Assert.Equal("archive://sensor-01/2026/11/24/record-000001", all[0].RawRecordRef);
    }

    [Fact]
    public void Ingest_MultipleConflictingAttempts_IncrementConflictsDetectedPerAttempt()
    {
        var store = new IdempotentEventStore();
        var original = MakeEvent("123", "sha256:abc", "archive://sensor-01/2026/11/24/record-000001");
        var conflict1 = MakeEvent("123", "sha256:xyz", "archive://sensor-01/2026/11/24/record-000002");
        var conflict2 = MakeEvent("123", "sha256:999", "archive://sensor-01/2026/11/24/record-000003");

        store.Ingest(original);

        Assert.Throws<EventConflictException>(() => store.Ingest(conflict1));
        Assert.Throws<EventConflictException>(() => store.Ingest(conflict2));

        Assert.Equal(2, store.ConflictsDetected);
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Single(store.GetAll());
        Assert.Equal("sha256:abc", store.GetAll()[0].RawRecordHash);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Ingest_MissingOrBlankHashes_AreRejectedAndNeverTreatedAsDuplicates(string? invalidHash)
    {
        var store = new IdempotentEventStore();
        var ev1 = MakeEvent("123", invalidHash, "archive://sensor-01/2026/11/24/record-000001");
        var ev2 = MakeEvent("123", invalidHash, "archive://sensor-01/2026/11/24/record-000002");

        Assert.Throws<ContractValidationException>(() => store.Ingest(ev1));
        Assert.Throws<ContractValidationException>(() => store.Ingest(ev2));

        Assert.Empty(store.GetAll());
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);
    }

    [Fact]
    public async Task Ingest_ConcurrentSameHash_InsertsOnceAndDeduplicatesAllOthers()
    {
        const int workers = 16;
        var store = new IdempotentEventStore();
        using var barrier = new Barrier(workers);
        var results = new ConcurrentBag<(bool Inserted, CanonicalEvent Event)>();

        var tasks = Enumerable.Range(0, workers)
            .Select(i => Task.Run(() =>
            {
                var ev = MakeEvent("concurrent-same", "sha256:same", $"archive://sensor-01/2026/11/24/record-{i:D6}");
                barrier.SignalAndWait();
                results.Add(store.Ingest(ev));
            }))
            .ToArray();

        await Task.WhenAll(tasks);

        var inserted = results.Where(r => r.Inserted).ToList();
        var duplicates = results.Where(r => !r.Inserted).ToList();

        Assert.Single(inserted);
        Assert.Equal(workers - 1, duplicates.Count);
        Assert.All(duplicates, d => Assert.Equal(inserted[0].Event, d.Event));
        Assert.Equal(workers - 1, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Single(store.GetAll());
    }

    [Fact]
    public async Task Ingest_ConcurrentDifferentHashes_StoresOneWinnerAndConflictsReferToWinner()
    {
        const int perHashWorkers = 8;
        const int totalWorkers = perHashWorkers * 2;
        const string hashA = "sha256:aaa";
        const string hashB = "sha256:bbb";

        var store = new IdempotentEventStore();
        using var barrier = new Barrier(totalWorkers);
        var inserted = new ConcurrentBag<CanonicalEvent>();
        var duplicates = new ConcurrentBag<CanonicalEvent>();
        var conflicts = new ConcurrentBag<(string ExpectedIncomingRef, EventConflictException Exception)>();

        var tasks = Enumerable.Range(0, totalWorkers)
            .Select(i => Task.Run(() =>
            {
                var hash = i % 2 == 0 ? hashA : hashB;
                var rawRef = $"archive://sensor-01/2026/11/24/record-{hash[^3..]}-{i:D2}";
                var ev = MakeEvent("concurrent-diff", hash, rawRef);
                barrier.SignalAndWait();

                try
                {
                    var (wasInserted, stored) = store.Ingest(ev);
                    if (wasInserted)
                        inserted.Add(stored);
                    else
                        duplicates.Add(stored);
                }
                catch (EventConflictException ex)
                {
                    conflicts.Add((rawRef, ex));
                }
            }))
            .ToArray();

        await Task.WhenAll(tasks);

        Assert.Single(inserted);
        var winner = inserted.Single();
        var winningHash = winner.RawRecordHash;
        var losingHash = winningHash == hashA ? hashB : hashA;

        Assert.Equal(perHashWorkers - 1, duplicates.Count);
        Assert.All(duplicates, d => Assert.Equal(winner, d));

        Assert.Equal(perHashWorkers, conflicts.Count);
        Assert.All(conflicts, item =>
        {
            Assert.Equal(winner.EventId, item.Exception.EventId);
            Assert.Equal(winningHash, item.Exception.ExistingRawRecordHash);
            Assert.Equal(losingHash, item.Exception.IncomingRawRecordHash);
            Assert.Equal(winner.RawRecordRef, item.Exception.ExistingRawRecordRef);
            Assert.Equal(item.ExpectedIncomingRef, item.Exception.IncomingRawRecordRef);
        });

        Assert.Equal(perHashWorkers - 1, store.DuplicateRetriesDropped);
        Assert.Equal(perHashWorkers, store.ConflictsDetected);

        var all = store.GetAll();
        Assert.Single(all);
        Assert.Equal(winner, all[0]);
    }

    [Fact]
    public void PipelineReplay_QuarantinesConflictingRecordAndContinuesProcessing()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = new SuricataEveAlertAdapter();

        var entry1 = archive.Append(
            """{"event_type":"alert","timestamp":"2026-11-24T00:42:10.100Z","flow_id":9876543210,"src_ip":"192.0.2.10","src_port":50001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2028000,"signature":"ET POLICY Alert 1","category":"Potentially Bad Traffic","severity":2,"rev":1}}""",
            "suricata-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var entry2 = archive.Append(
            """{"event_type":"alert","timestamp":"2026-11-24T00:42:10.100Z","flow_id":9876543210,"src_ip":"192.0.2.10","src_port":50002,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2028000,"signature":"ET POLICY Alert 2","category":"Potentially Bad Traffic","severity":2,"rev":1}}""",
            "suricata-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var entry3 = archive.Append(
            """{"event_type":"alert","timestamp":"2026-11-24T00:42:11.000Z","flow_id":9876543211,"src_ip":"192.0.2.10","src_port":50003,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2028001,"signature":"ET POLICY Alert 3","category":"Potentially Bad Traffic","severity":2,"rev":1}}""",
            "suricata-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        // Verify the real adapter collision path rather than assuming a collision.
        Assert.NotEqual(entry1.RawRecordHash, entry2.RawRecordHash);
        var t = DateTimeOffset.Parse("2026-11-24T00:42:12Z");
        var norm1 = adapter.Normalize(entry1, "norm-1", "ep-1", 0, t);
        var norm2 = adapter.Normalize(entry2, "norm-1", "ep-1", 0, t);
        Assert.Equal(norm1.EventId, norm2.EventId);

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, [adapter]);

        var replayed = pipeline.ReplayArchive();

        Assert.Equal(2, replayed.Count);
        Assert.Equal(2, store.GetAll().Count);
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Equal(1, store.ConflictsDetected);

        var preserved = store.GetAll().Single(e => e.EventId == norm1.EventId);
        Assert.Equal(entry1.RawRecordHash, preserved.RawRecordHash);
        Assert.Equal(50001, preserved.Network.SrcPort);

        var quarantined = Assert.Single(pipeline.Quarantine);
        Assert.Equal(nameof(EventConflictException), quarantined.ErrorType);
        Assert.Equal(entry2.RawRecordRef, quarantined.RawRecordRef);
        Assert.Contains(norm1.EventId, quarantined.Reason);
        Assert.Contains(entry1.RawRecordHash, quarantined.Reason);
        Assert.Contains(entry2.RawRecordHash, quarantined.Reason);
        Assert.Contains(entry1.RawRecordRef, quarantined.Reason);
        Assert.Contains(entry2.RawRecordRef, quarantined.Reason);
    }
}
