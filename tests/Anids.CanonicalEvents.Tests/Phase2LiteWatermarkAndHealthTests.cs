using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Streaming;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class Phase2LiteWatermarkAndHealthTests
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

    private static CanonicalEvent BuildHealthEvent(string id, DateTimeOffset eventTimeUtc, DateTimeOffset ingestTimeUtc)
    {
        var source = new SourceProvenance("s1", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.sensor_health,
            CanonicalEvent.BuildRetrySafeEventId(source, id, EventType.sensor_health),
            new EventIdentity("norm-1", "ep-1", id),
            source,
            new EventTimestamps(eventTimeUtc, eventTimeUtc, ingestTimeUtc),
            new CorrelationMetadata(null, null, 0, "span-a"),
            new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            new SensorHealthPayload("healthy", 0, 0, 0.1, "h1"),
            new ObservationQuality(false, false, null, "h1", new Dictionary<string, MissingReason>()),
            $"archive://s1/2026/12/01/{id}",
            $"sha256:{id}");
    }

    // -------------------------------------------------------------------------
    // PIPE-01: Future-timestamp (year 2099) watermark poisoning protection + historical replay compatibility
    // -------------------------------------------------------------------------

    [Fact]
    public void Pipe01_FutureYear2099Event_DoesNotPoisonWatermark_WhileHistoricalReplayStaysOnTime()
    {
        var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10));
        var t0 = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);

        // 1. Normal event at 10:00:00Z establishes watermark at 09:59:55Z.
        var d0 = router.Evaluate(BuildHealthEvent("ev-0", t0, t0.AddSeconds(1)));
        Assert.Equal(LatenessDisposition.OnTime, d0.Disposition);

        // 2. Poisoned event with EventTime = 2099-01-01 while IngestTime = 10:00:02Z -> MUST NOT advance watermark!
        var poisonedTime = new DateTimeOffset(2099, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var dPoison = router.Evaluate(BuildHealthEvent("ev-poison", poisonedTime, t0.AddSeconds(2)));
        Assert.Equal(LatenessDisposition.FutureSkewed, dPoison.Disposition);
        Assert.Equal(1, router.FutureSkewedCount);
        Assert.Equal(t0.AddSeconds(-5), router.CurrentWatermarkUtc);

        // 3. 50 legitimate subsequent events at 10:01:xx must ALL be OnTime (zero false TooLateRouted).
        for (var i = 1; i <= 50; i++)
        {
            var t = t0.AddMinutes(1).AddSeconds(i);
            var d = router.Evaluate(BuildHealthEvent($"ev-ok-{i}", t, t.AddSeconds(1)));
            Assert.Equal(LatenessDisposition.OnTime, d.Disposition);
        }
        Assert.Equal(0, router.TooLateCount);
        Assert.Empty(router.LateEventStream);

        // 4. Negative/Legitimate Control: Historical replay (2017 event ingested in 2026) stays OnTime!
        var replayRouter = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10));
        var hist2017 = new DateTimeOffset(2017, 7, 4, 12, 0, 0, TimeSpan.Zero);
        var dHist = replayRouter.Evaluate(BuildHealthEvent("hist-1", hist2017, t0));
        Assert.Equal(LatenessDisposition.OnTime, dHist.Disposition);
    }

    // -------------------------------------------------------------------------
    // DET-01 & DET-02: Pipeline-hosted cumulative kernel_drops delta tracking & CaptureDegraded propagation
    // -------------------------------------------------------------------------

    [Fact]
    public void Det01AndDet02_CumulativeKernelDropsRecoversToHealthyWhenUnchanged_PropagatesDegradedToTraffic_AndDetectsCounterReset()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(
            archive, store, AllAdapters(), validateEvent: ContractValidator.Validate);

        var t0 = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
        var archivedAt = t0.AddMinutes(10);
        var ingestAt = archivedAt.AddSeconds(1);

        // 1. First Suricata stats tick reports cumulative kernel_drops = 12 -> degraded!
        var stats1 = archive.Append(
            """{"timestamp":"2026-12-01T10:00:00Z","event_type":"stats","sensor_health_epoch":"h-1","stats":{"capture":{"kernel_drops":12}}}""",
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: archivedAt);
        var evStats1 = pipeline.ProcessArchiveEntry(stats1, ingestAt).Event;
        Assert.Equal("degraded", Assert.IsType<SensorHealthPayload>(evStats1.Payload).HealthState);
        Assert.True(evStats1.Quality.CaptureDegraded);

        // 2. Subsequent Suricata alert/flow from the SAME (suri-01, boot-1) while degraded -> MUST inherit CaptureDegraded = true & SensorHealthEpoch!
        var alertWhileDegraded = archive.Append(
            """{"timestamp":"2026-12-01T10:00:15Z","flow_id":701,"event_type":"alert","src_ip":"192.0.2.10","src_port":51000,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2001,"signature":"ET TEST","severity":2}}""",
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: archivedAt);
        var evAlertDegraded = pipeline.ProcessArchiveEntry(alertWhileDegraded, ingestAt).Event;
        Assert.True(evAlertDegraded.Quality.CaptureDegraded);
        Assert.Equal("h-1", evAlertDegraded.Quality.SensorHealthEpoch);

        // 3. Second Suricata stats tick still reports cumulative kernel_drops = 12 (delta = 0!) -> MUST recover to healthy!
        var stats2 = archive.Append(
            """{"timestamp":"2026-12-01T10:00:30Z","event_type":"stats","sensor_health_epoch":"h-2","stats":{"capture":{"kernel_drops":12}}}""",
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: archivedAt);
        var evStats2 = pipeline.ProcessArchiveEntry(stats2, ingestAt).Event;
        Assert.Equal("healthy", Assert.IsType<SensorHealthPayload>(evStats2.Payload).HealthState);
        Assert.False(evStats2.Quality.CaptureDegraded);

        // 4. Subsequent alert after recovery -> CaptureDegraded = false!
        var alertAfterRecovery = archive.Append(
            """{"timestamp":"2026-12-01T10:00:45Z","flow_id":702,"event_type":"alert","src_ip":"192.0.2.10","src_port":51001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2002,"signature":"ET OK","severity":2}}""",
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: archivedAt);
        var evAlertHealthy = pipeline.ProcessArchiveEntry(alertAfterRecovery, ingestAt).Event;
        Assert.False(evAlertHealthy.Quality.CaptureDegraded);

        // 5. Counter reset detection (12 -> 3 means engine reset and dropped 3 new packets!) -> degraded again!
        var stats3Reset = archive.Append(
            """{"timestamp":"2026-12-01T10:01:00Z","event_type":"stats","sensor_health_epoch":"h-3","stats":{"capture":{"kernel_drops":3}}}""",
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: archivedAt);
        var evStats3 = pipeline.ProcessArchiveEntry(stats3Reset, ingestAt).Event;
        Assert.Equal("degraded", Assert.IsType<SensorHealthPayload>(evStats3.Payload).HealthState);
        Assert.True(evStats3.Quality.CaptureDegraded);

        // 6. Purity check: SensorHealthAdapter itself remains stateless when called directly twice with kernel_drops=12!
        var pureAdapter = new SensorHealthAdapter();
        var direct1 = pureAdapter.Normalize(stats1, "n", "e", 0, ingestAt);
        var direct2 = pureAdapter.Normalize(stats2, "n", "e", 0, ingestAt);
        Assert.Equal("degraded", Assert.IsType<SensorHealthPayload>(direct1.Payload).HealthState);
        Assert.Equal("degraded", Assert.IsType<SensorHealthPayload>(direct2.Payload).HealthState);
    }
}
