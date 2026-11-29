using System.Reflection;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Features;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class StatefulFeatureEngineFlowDeduplicationTests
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

    private static CanonicalEvent BuildFlowSnapshotEvent(
        string sensorId,
        string sensorEpoch,
        string? nativeFlowId,
        string? communityId,
        ushort communityIdSeed,
        string observationDomain,
        string ipProtocol,
        DateTimeOffset flowStartUtc,
        DateTimeOffset lastSeenUtc,
        long l4Bytes,
        int seq = 1,
        DateTimeOffset? eventTimeUtc = null,
        string? eventIdOverride = null)
    {
        var evTime = eventTimeUtc ?? lastSeenUtc;
        var source = new SourceProvenance(sensorId, sensorEpoch, "anids-flow-sensor", "0.1.0", "sha256:cfg", observationDomain);
        var sourceRecordId = nativeFlowId ?? $"anon-{Guid.NewGuid():N}";
        var eventId = eventIdOverride ?? CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.flow_snapshot, seq);

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_snapshot,
            eventId,
            new EventIdentity("norm-1", "ep-1", sourceRecordId),
            source,
            new EventTimestamps(evTime, evTime, evTime),
            new CorrelationMetadata(nativeFlowId, communityId, communityIdSeed, observationDomain),
            new NetworkContext(ipProtocol, "192.0.2.10", 51432, "198.51.100.20", 443, Direction.initiator_to_responder, true,
                new NetworkAccounting(10, l4Bytes + 400, l4Bytes, null)),
            new FlowSnapshotPayload(FlowStage.active, "checkpoint", seq, flowStartUtc, lastSeenUtc, evTime, false, "tls", null, null, null),
            new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>()),
            $"archive://{sensorId}/{eventId}",
            $"sha256:{Guid.NewGuid():N}"
        );
    }

    private static CanonicalEvent BuildFlowSummaryEvent(
        string sensorId,
        string sensorEpoch,
        string? nativeFlowId,
        string? communityId,
        ushort communityIdSeed,
        string observationDomain,
        string ipProtocol,
        DateTimeOffset eventTimeUtc,
        DateTimeOffset? flowStartUtc,
        DateTimeOffset? flowEndUtc,
        long l4Bytes)
    {
        var source = new SourceProvenance(sensorId, sensorEpoch, "zeek", "6.0.0", "sha256:cfg", observationDomain);
        var sourceRecordId = nativeFlowId ?? $"anon-{Guid.NewGuid():N}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.flow_summary);
        double? duration = (flowStartUtc.HasValue && flowEndUtc.HasValue)
            ? (flowEndUtc.Value - flowStartUtc.Value).TotalSeconds
            : null;

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_summary,
            eventId,
            new EventIdentity("norm-1", "ep-1", sourceRecordId),
            source,
            new EventTimestamps(eventTimeUtc, eventTimeUtc, eventTimeUtc),
            new CorrelationMetadata(nativeFlowId, communityId, communityIdSeed, observationDomain),
            new NetworkContext(ipProtocol, "192.0.2.10", 51432, "198.51.100.20", 443, Direction.initiator_to_responder, true,
                new NetworkAccounting(20, l4Bytes + 500, l4Bytes, null)),
            new FlowSummaryPayload(FlowStage.final, duration, "SF", "ShADadFf", true, "ssl", flowStartUtc, flowEndUtc),
            new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>()),
            $"archive://{sensorId}/{eventId}",
            $"sha256:{Guid.NewGuid():N}"
        );
    }

    private static string DefaultCid =>
        CommunityIdCalculator.Compute("192.0.2.10", 51432, "198.51.100.20", 443, "tcp", seed: 0)!;

    // -------------------------------------------------------------------------
    // 1. Multi-sensor deduplication (including exact Demo scenario: 810 + 6770 -> 6770)
    // -------------------------------------------------------------------------

    [Fact]
    public void MultiSensor_SameFlow_DeduplicatesBytesAndProtectsBaseline_IncludingDemoScenario()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        // Exact demo flow seen by both anids-flow-sensor (810B) and Zeek (1850 + 4920 = 6770B) on span-a.
        var snapshotEntry = archive.Append(
            """{"native_flow_id":"flow-abc","event_time":"2026-11-24T00:42:10.250Z","observed_time":"2026-11-24T00:42:10.255Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","direction":"initiator_to_responder","initiator_known":true,"packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false,"app_protocol":"tls"}""",
            "anids-flow-sensor-01", "boot-1", "anids-flow-sensor", "0.1.0", "sha256:cfg", "span-a");

        var zeekEntry = archive.Append(
            """{"_log_type":"conn","ts":"2026-11-24T00:42:10.100Z","uid":"C9m1p4Conn01","id.orig_h":"192.0.2.10","id.orig_p":51432,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.85,"orig_bytes":1850,"resp_bytes":4920,"orig_ip_bytes":2100,"resp_ip_bytes":5240,"orig_pkts":14,"resp_pkts":12,"conn_state":"SF","history":"ShADadFf"}""",
            "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a");

        var (_, snapEv) = pipeline.ProcessArchiveEntry(snapshotEntry);
        var (_, zeekEv) = pipeline.ProcessArchiveEntry(zeekEntry);

        Assert.Equal(snapEv.Correlation.CommunityId, zeekEv.Correlation.CommunityId);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        var (sup1, _) = engine.UpdateAndExtract(snapEv);
        var (sup2, unsup2) = engine.UpdateAndExtract(zeekEv);

        Assert.Equal(810.0, sup1.ImputedValues[0]);
        Assert.Equal(6770.0, sup2.ImputedValues[0]); // Must be Max(810, 6770) = 6770, NOT 7580.
        Assert.Equal(6770.0 - 810.0, unsup2.RawOrBaselineDeltaValues[0]);
    }

    // -------------------------------------------------------------------------
    // 2. Clock skew within tolerance
    // -------------------------------------------------------------------------

    [Fact]
    public void MultiSensor_ClockSkewWithinTolerance_DeduplicatesAsSingleFlow()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        var evSensor1 = BuildFlowSummaryEvent("zeek-01", "b1", "uid-1", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(10), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(10), l4Bytes: 5000);
        // Sensor 2 clock is skewed by +3 seconds (within default 5s tolerance).
        var evSensor2 = BuildFlowSnapshotEvent("flow-02", "b1", "fid-2", DefaultCid, 0, "span-a", "tcp",
            flowStartUtc: t0.AddSeconds(13), lastSeenUtc: t0.AddSeconds(14), l4Bytes: 7000);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(evSensor1);
        var (sup, _) = engine.UpdateAndExtract(evSensor2);

        Assert.Equal(7000.0, sup.ImputedValues[0]); // Deduplicated to Max(5000, 7000), not 12000.
    }

    // -------------------------------------------------------------------------
    // 3. Sequential 5-tuple reuse beyond tolerance
    // -------------------------------------------------------------------------

    [Fact]
    public void Sequential5TupleReuse_BeyondTolerance_CountsAsDistinctSessions()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        var session1 = BuildFlowSummaryEvent("zeek-01", "b1", "uid-s1", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 5000);
        // Distinct session 2 minutes later reusing exact same 5-tuple (still inside 5-min window).
        var session2 = BuildFlowSummaryEvent("zeek-02", "b1", "uid-s2", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddMinutes(2).AddSeconds(5), flowStartUtc: t0.AddMinutes(2), flowEndUtc: t0.AddMinutes(2).AddSeconds(5), l4Bytes: 3000);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(session1);
        var (sup, _) = engine.UpdateAndExtract(session2);

        Assert.Equal(8000.0, sup.ImputedValues[0]); // Must be Sum(5000, 3000) = 8000, not Max = 5000.
    }

    // -------------------------------------------------------------------------
    // 4. Different NativeFlowIds on same sensor + epoch within tolerance
    // -------------------------------------------------------------------------

    [Fact]
    public void SameSensorAndEpoch_DistinctNativeFlowIdsWithinTolerance_AreNotMerged()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        var flow1 = BuildFlowSummaryEvent("zeek-01", "boot-1", "uid-1", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 4000);
        // Only 1 second gap (< 5s tolerance), but same sensor+epoch assigned a different NativeFlowId.
        var flow2 = BuildFlowSummaryEvent("zeek-01", "boot-1", "uid-2", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(10), flowStartUtc: t0.AddSeconds(6), flowEndUtc: t0.AddSeconds(10), l4Bytes: 2500);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(flow1);
        var (sup, _) = engine.UpdateAndExtract(flow2);

        Assert.Equal(6500.0, sup.ImputedValues[0]); // Distinct flows: 4000 + 2500.
    }

    // -------------------------------------------------------------------------
    // 5. EXPLICIT: Same SensorId, same SensorEpoch, SAME NativeFlowId reused beyond tolerance
    // -------------------------------------------------------------------------

    [Fact]
    public void SameSensorAndEpoch_ReusedNativeFlowIdBeyondTolerance_CountsAsDistinctSessions()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Flow 1 expires at 10:00:05Z with NativeFlowId = "slot-42".
        var flow1 = BuildFlowSnapshotEvent("flow-01", "boot-1", "slot-42", DefaultCid, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(5), l4Bytes: 4000, seq: 1);
        // 55 seconds later (> 5s tolerance), same sensor & epoch reuses NativeFlowId = "slot-42" for a new session.
        var flow2 = BuildFlowSnapshotEvent("flow-01", "boot-1", "slot-42", DefaultCid, 0, "span-a", "tcp",
            flowStartUtc: t0.AddMinutes(1), lastSeenUtc: t0.AddMinutes(1).AddSeconds(5), l4Bytes: 3000, seq: 2);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(flow1);
        var (sup, _) = engine.UpdateAndExtract(flow2);

        Assert.Equal(7000.0, sup.ImputedValues[0]); // Must NOT pre-collapse: 4000 + 3000 = 7000 (not 4000).
    }

    // -------------------------------------------------------------------------
    // 6. Same NativeFlowId across different SensorEpochs
    // -------------------------------------------------------------------------

    [Fact]
    public void SameNativeFlowIdAcrossDifferentSensorEpochs_BeyondTolerance_AreNotPreCollapsed()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        var beforeRestart = BuildFlowSnapshotEvent("flow-01", "boot-1", "flow-1", DefaultCid, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(5), l4Bytes: 4500, seq: 1);
        var afterRestart = BuildFlowSnapshotEvent("flow-01", "boot-2", "flow-1", DefaultCid, 0, "span-a", "tcp",
            flowStartUtc: t0.AddMinutes(1), lastSeenUtc: t0.AddMinutes(1).AddSeconds(5), l4Bytes: 2500, seq: 1);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(beforeRestart);
        var (sup, _) = engine.UpdateAndExtract(afterRestart);

        Assert.Equal(7000.0, sup.ImputedValues[0]); // Distinct epochs + non-overlapping: 4500 + 2500.
    }

    [Fact]
    public void SameSensor_DifferentSensorEpochs_WithSharedCommunityIdAndOverlappingIntervals_MergeUsingMax()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Option A: Same SensorId, different SensorEpoch ("boot-1" vs "boot-2"), different NativeFlowId,
        // shared CommunityId partition and overlapping valid intervals -> merged via Max(bytes), not Sum(bytes).
        var epoch1 = BuildFlowSummaryEvent("zeek-01", "boot-1", "uid-ep1", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(10), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(10), l4Bytes: 4200);
        var epoch2 = BuildFlowSummaryEvent("zeek-01", "boot-2", "uid-ep2", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(12), flowStartUtc: t0.AddSeconds(8), flowEndUtc: t0.AddSeconds(12), l4Bytes: 6800);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(epoch1);
        var (sup, _) = engine.UpdateAndExtract(epoch2);

        Assert.Equal(6800.0, sup.ImputedValues[0]); // Must be Max(4200, 6800) = 6800, NOT Sum = 11000.
    }

    // -------------------------------------------------------------------------
    // 7. Anti-transitive Complete-Linkage (A-B-C chain must NOT merge C with A)
    // -------------------------------------------------------------------------

    [Fact]
    public void AntiTransitiveCompleteLinkage_DoesNotChainDistantSessions()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Default tolerance = 5s:
        // A = [00, 05], B = [09, 14] (gap to A = 4s <= 5s -> B joins {A}),
        // C = [18, 23] (gap to B = 4s <= 5s, but gap to A = 13s > 5s -> Complete-Linkage MUST NOT join C to {A, B}).
        var evA = BuildFlowSummaryEvent("sensor-a", "b1", "a1", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 1000);
        var evB = BuildFlowSummaryEvent("sensor-b", "b1", "b1", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(14), flowStartUtc: t0.AddSeconds(9), flowEndUtc: t0.AddSeconds(14), l4Bytes: 2000);
        var evC = BuildFlowSummaryEvent("sensor-c", "b1", "c1", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(23), flowStartUtc: t0.AddSeconds(18), flowEndUtc: t0.AddSeconds(23), l4Bytes: 3000);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(evA);
        engine.UpdateAndExtract(evB);
        var (sup, _) = engine.UpdateAndExtract(evC);

        // {A, B} -> Max(1000, 2000) = 2000; {C} -> 3000; Total = 5000 (NOT 3000 from chaining, NOT 6000 from no dedup).
        Assert.Equal(5000.0, sup.ImputedValues[0]);
    }

    // -------------------------------------------------------------------------
    // 8. Ambiguous matching: candidate compatible with 2 clusters is kept standalone
    // -------------------------------------------------------------------------

    [Fact]
    public void AmbiguousMatching_CandidateCompatibleWithMultipleClusters_IsKeptStandalone()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Sensor 1 has two distinct sessions A (00-10) and B (08-18) with different NativeFlowIds.
        var evA = BuildFlowSummaryEvent("sensor-1", "b1", "uid-A", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(10), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(10), l4Bytes: 1000);
        var evB = BuildFlowSummaryEvent("sensor-1", "b1", "uid-B", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(18), flowStartUtc: t0.AddSeconds(8), flowEndUtc: t0.AddSeconds(18), l4Bytes: 2000);
        // Sensor 2 observes C (09-11), which overlaps BOTH A and B -> ambiguous!
        var evC = BuildFlowSummaryEvent("sensor-2", "b1", "uid-C", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(11), flowStartUtc: t0.AddSeconds(9), flowEndUtc: t0.AddSeconds(11), l4Bytes: 500);

        // Run in two different arrival orders to confirm deterministic, order-independent result.
        var engine1 = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine1.UpdateAndExtract(evA);
        engine1.UpdateAndExtract(evB);
        var (sup1, _) = engine1.UpdateAndExtract(evC);

        var engine2 = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine2.UpdateAndExtract(evB);
        engine2.UpdateAndExtract(evA);
        var (sup2, _) = engine2.UpdateAndExtract(evC);

        // Conservative policy: C is NOT arbitrarily merged into A or B -> 1000 + 2000 + 500 = 3500.
        Assert.Equal(3500.0, sup1.ImputedValues[0]);
        Assert.Equal(3500.0, sup2.ImputedValues[0]);
    }

    // -------------------------------------------------------------------------
    // 9. Invalid time interval (End < Start): never swapped, never merged cross-sensor
    // -------------------------------------------------------------------------

    [Fact]
    public void InvalidTimeInterval_EndBeforeStart_IsNotSwappedAndNeverMergedCrossSensor()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        var validFlow = BuildFlowSummaryEvent("zeek-01", "b1", "uid-ok", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(10), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(10), l4Bytes: 5000);
        // Corrupted snapshot with LastSeenTime (10:00:02) < FlowStartTime (10:00:08).
        var invalidFlow = BuildFlowSnapshotEvent("flow-02", "b1", "fid-bad", DefaultCid, 0, "span-a", "tcp",
            flowStartUtc: t0.AddSeconds(8), lastSeenUtc: t0.AddSeconds(2), l4Bytes: 1500, eventTimeUtc: t0.AddSeconds(10));

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(validFlow);
        var (sup, _) = engine.UpdateAndExtract(invalidFlow);

        // Invalid interval must NOT be swapped to [02, 08] and must NOT merge with validFlow -> 5000 + 1500 = 6500.
        Assert.Equal(6500.0, sup.ImputedValues[0]);
    }

    // -------------------------------------------------------------------------
    // 10. Missing interval bounds (FlowEndTime = null / legacy payload without start/end)
    // -------------------------------------------------------------------------

    [Fact]
    public void MissingIntervalBounds_FallBackToEventTimeSafely_AndDeduplicateMatchingCrossSensor()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Zeek without duration: FlowStartTime = t0, FlowEndTime = null, EventTime = t0.
        var zeekNoEnd = BuildFlowSummaryEvent("zeek-01", "b1", "uid-noend", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0, flowStartUtc: t0, flowEndUtc: null, l4Bytes: 2000);
        // Legacy summary without FlowStartTime or FlowEndTime at all (both null), EventTime = t0 + 1s.
        var legacySummary = BuildFlowSummaryEvent("sensor-2", "b1", "fid-leg", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(1), flowStartUtc: null, flowEndUtc: null, l4Bytes: 3500);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(zeekNoEnd);
        var (sup, _) = engine.UpdateAndExtract(legacySummary);

        // Intervals [t0, t0] and [t0+1s, t0+1s] overlap within 5s tolerance -> Max(2000, 3500) = 3500.
        Assert.Equal(3500.0, sup.ImputedValues[0]);
    }

    // -------------------------------------------------------------------------
    // 11. Partition isolation: different Seed, ObservationDomain, or IpProtocol never merge
    // -------------------------------------------------------------------------

    [Fact]
    public void PartitionIsolation_DifferentSeedOrDomainOrProtocol_NeverMerge()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");

        // Same CommunityId string & ObservationDomain, but DIFFERENT CommunityIdSeed (0 vs 1).
        var seed0 = BuildFlowSummaryEvent("zeek-01", "b1", "uid-s0", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 1000);
        var seed1 = BuildFlowSummaryEvent("zeek-02", "b1", "uid-s1", DefaultCid, 1, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 2000);

        var engineSeed = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engineSeed.UpdateAndExtract(seed0);
        var (supSeed, _) = engineSeed.UpdateAndExtract(seed1);
        Assert.Equal(3000.0, supSeed.ImputedValues[0]);

        // Same CommunityId string & ObservationDomain, but DIFFERENT IpProtocol ("tcp" vs "udp").
        var tcpEv = BuildFlowSummaryEvent("zeek-01", "b1", "uid-t", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 1000);
        var udpEv = BuildFlowSummaryEvent("zeek-02", "b1", "uid-u", DefaultCid, 0, "span-a", "udp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 2000);

        var engineProto = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engineProto.UpdateAndExtract(tcpEv);
        var (supProto, _) = engineProto.UpdateAndExtract(udpEv);
        Assert.Equal(3000.0, supProto.ImputedValues[0]);

        // Different ObservationDomain ("span-a" vs "span-b") -> separate entity windows altogether.
        var spanA = BuildFlowSummaryEvent("zeek-01", "b1", "uid-a", DefaultCid, 0, "span-a", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 1000);
        var spanB = BuildFlowSummaryEvent("zeek-02", "b1", "uid-b", DefaultCid, 0, "span-b", "tcp",
            eventTimeUtc: t0.AddSeconds(5), flowStartUtc: t0, flowEndUtc: t0.AddSeconds(5), l4Bytes: 2000);

        var engineDomain = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        var (supA, _) = engineDomain.UpdateAndExtract(spanA);
        var (supB, _) = engineDomain.UpdateAndExtract(spanB);
        Assert.Equal(1000.0, supA.ImputedValues[0]);
        Assert.Equal(2000.0, supB.ImputedValues[0]);
        Assert.Equal(2, engineDomain.ActiveEntityCount);
    }

    // -------------------------------------------------------------------------
    // 12. No-CommunityId fallback
    // -------------------------------------------------------------------------

    [Fact]
    public void NoCommunityId_PreservesExistingPerSensorFallback()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Same sensor + epoch + NativeFlowId without CommunityId -> Max(1000, 1800) = 1800.
        var snap1 = BuildFlowSnapshotEvent("s1", "b1", "f1", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(1), l4Bytes: 1000, seq: 1);
        var snap2 = BuildFlowSnapshotEvent("s1", "b1", "f1", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(2), l4Bytes: 1800, seq: 2);
        // Same sensor + SAME NativeFlowId ("f1") + overlapping timestamps, but DIFFERENT SensorEpoch ("b2") -> must NOT merge: 1800 + 700 = 2500.
        var differentEpochSameId = BuildFlowSnapshotEvent("s1", "b2", "f1", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(2), l4Bytes: 700, seq: 1);
        // NativeFlowId = null on same sensor + epoch -> falls back to EventId, so two distinct events must NOT merge: 2500 + 300 + 400 = 3200.
        var nullFlowId1 = BuildFlowSnapshotEvent("s1", "b1", nativeFlowId: null, communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(2), l4Bytes: 300, seq: 1, eventIdOverride: "s1:b1:null-ev-1:flow_snapshot");
        var nullFlowId2 = BuildFlowSnapshotEvent("s1", "b1", nativeFlowId: null, communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(2), l4Bytes: 400, seq: 1, eventIdOverride: "s1:b1:null-ev-2:flow_snapshot");
        // Different sensor without CommunityId -> summed: 3200 + 500 = 3700.
        var otherSensor = BuildFlowSnapshotEvent("s2", "b1", "f2", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(2), l4Bytes: 500, seq: 1);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(snap1);
        var (sup2, _) = engine.UpdateAndExtract(snap2);
        var (supEpoch, _) = engine.UpdateAndExtract(differentEpochSameId);
        var (supNull1, _) = engine.UpdateAndExtract(nullFlowId1);
        var (supNull2, _) = engine.UpdateAndExtract(nullFlowId2);
        var (supOther, _) = engine.UpdateAndExtract(otherSensor);

        Assert.Equal(1800.0, sup2.ImputedValues[0]);
        Assert.Equal(2500.0, supEpoch.ImputedValues[0]);
        Assert.Equal(2800.0, supNull1.ImputedValues[0]);
        Assert.Equal(3200.0, supNull2.ImputedValues[0]);
        Assert.Equal(3700.0, supOther.ImputedValues[0]);
    }

    [Fact]
    public void NoCommunityId_ReusedNativeFlowIdBeyondTolerance_CountsAsDistinctSessions()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Same SensorId, same SensorEpoch, same NativeFlowId ("flow-42"), CommunityId = null.
        // Flow 1: [10:00:00, 10:00:05] = 4000 bytes.
        var flow1 = BuildFlowSnapshotEvent("s1", "b1", "flow-42", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(5), l4Bytes: 4000, seq: 1);
        // Flow 2: [10:02:00, 10:02:05] = 3000 bytes (gap = 115s > 5s tolerance).
        var flow2 = BuildFlowSnapshotEvent("s1", "b1", "flow-42", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0.AddMinutes(2), lastSeenUtc: t0.AddMinutes(2).AddSeconds(5), l4Bytes: 3000, seq: 2);

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(flow1);
        var (sup, _) = engine.UpdateAndExtract(flow2);

        Assert.Equal(7000.0, sup.ImputedValues[0]); // Must be Sum(4000, 3000) = 7000, NOT Max = 4000.
    }

    [Fact]
    public void NoCommunityId_InvalidIntervalWithSameNativeFlowId_IsIsolatedAndRetainsBytes()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        // Same (SensorId, SensorEpoch, NativeFlowId) and CommunityId = null.
        var validFlow = BuildFlowSnapshotEvent("s1", "b1", "flow-99", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0, lastSeenUtc: t0.AddSeconds(10), l4Bytes: 5000, seq: 1);
        // Invalid interval (LastSeenTime 10:00:02 < FlowStartTime 10:00:08).
        var invalidFlow = BuildFlowSnapshotEvent("s1", "b1", "flow-99", communityId: null, 0, "span-a", "tcp",
            flowStartUtc: t0.AddSeconds(8), lastSeenUtc: t0.AddSeconds(2), l4Bytes: 1500, seq: 2, eventTimeUtc: t0.AddSeconds(10));

        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        engine.UpdateAndExtract(validFlow);
        var (sup, _) = engine.UpdateAndExtract(invalidFlow);

        Assert.Equal(6500.0, sup.ImputedValues[0]); // Invalid interval stays isolated: 5000 + 1500 = 6500, NOT 5000.
    }

    // -------------------------------------------------------------------------
    // 13. Constructor validation and backward compatibility
    // -------------------------------------------------------------------------

    [Fact]
    public void Constructor_SupportsOptionalFlowOverlapTolerance_RejectsNegativeValues_AndPreservesExistingCalls()
    {
        // Existing 0-, 1-, and 2-argument calls remain compatible.
        _ = new StatefulFeatureEngine();
        _ = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
        _ = new StatefulFeatureEngine(TimeSpan.FromMinutes(1), baselineTtl: TimeSpan.FromMinutes(2));

        // 3-parameter constructor with optional TimeSpan? flowOverlapTolerance must exist.
        var ctor = typeof(StatefulFeatureEngine).GetConstructor(
            [typeof(TimeSpan?), typeof(TimeSpan?), typeof(TimeSpan?)]);
        Assert.NotNull(ctor);

        var parameters = ctor!.GetParameters();
        Assert.True(parameters[2].HasDefaultValue);

        // Valid tolerance constructs cleanly.
        var engine = (StatefulFeatureEngine)ctor.Invoke([TimeSpan.FromMinutes(5), null, TimeSpan.FromSeconds(5)]);
        Assert.NotNull(engine);

        // Negative tolerance must throw ArgumentOutOfRangeException.
        var ex = Assert.Throws<TargetInvocationException>(() =>
            ctor.Invoke([TimeSpan.FromMinutes(5), null, TimeSpan.FromSeconds(-1)]));
        Assert.IsType<ArgumentOutOfRangeException>(ex.InnerException);
    }
}
