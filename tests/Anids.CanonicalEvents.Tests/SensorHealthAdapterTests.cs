using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class SensorHealthAdapterTests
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

    private static SensorHealthAdapter Adapter() => new();

    private static readonly DateTimeOffset IngestUtc = DateTimeOffset.Parse("2026-11-24T00:45:00Z");

    private const string SuricataHealthyStatsJson = """
        {
          "timestamp": "2026-11-24T00:42:12.500Z",
          "event_type": "stats",
          "stats": {
            "uptime": 120,
            "capture": {
              "kernel_packets": 15420,
              "kernel_drops": 0,
              "kernel_ifdrops": 0
            }
          }
        }
        """;

    private const string SuricataDegradedStatsJson = """
        {
          "timestamp": "2026-11-24T00:42:22.500Z",
          "event_type": "stats",
          "stats": {
            "uptime": 130,
            "capture": {
              "kernel_packets": 430313,
              "kernel_drops": 1420
            }
          }
        }
        """;

    private const string SuricataIfdropsOnlyJson = """
        {
          "timestamp": "2026-11-24T00:42:32.500Z",
          "event_type": "stats",
          "stats": {
            "uptime": 140,
            "capture": {
              "kernel_packets": 50000,
              "kernel_ifdrops": 7
            }
          }
        }
        """;

    private const string SuricataBothDropsJson = """
        {
          "timestamp": "2026-11-24T00:42:42.500Z",
          "event_type": "stats",
          "stats": {
            "uptime": 150,
            "capture": {
              "kernel_packets": 90000,
              "kernel_drops": 10,
              "kernel_ifdrops": 3
            }
          }
        }
        """;

    private const string ZeekTaggedHealthyStatsJson = """
        {
          "_log_type": "stats",
          "ts": 1795478401.250,
          "peer": "worker-1",
          "mem": 1250,
          "pkts_proc": 1542000,
          "bytes_recv": 1250400000,
          "pkts_dropped": 0,
          "pkts_link": 1542000
        }
        """;

    private const string ZeekUntaggedDegradedStatsJson = """
        {
          "ts": 1795478461.250,
          "peer": "worker-1",
          "mem": 1310,
          "pkts_proc": 1542000,
          "bytes_recv": 1250400000,
          "pkts_dropped": 42,
          "pkts_link": 1542042,
          "pkt_lag": 0.025
        }
        """;

    // -------------------------------------------------------------------------
    // 1. CanHandle — Suricata, Zeek, anids-shipper, and unsupported products
    // -------------------------------------------------------------------------

    [Fact]
    public void CanHandle_Suricata_AcceptsStatsAndRejectsOtherEventTypes()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var statsEntry = archive.Append(SuricataHealthyStatsJson, "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var flowEntry = archive.Append("""{"timestamp":"2026-11-24T00:42:12Z","event_type":"flow","flow_id":1}""", "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var alertEntry = archive.Append("""{"timestamp":"2026-11-24T00:42:12Z","event_type":"alert","flow_id":2}""", "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var dnsEntry = archive.Append("""{"timestamp":"2026-11-24T00:42:12Z","event_type":"dns","flow_id":3}""", "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        Assert.True(adapter.CanHandle(statsEntry));
        Assert.False(adapter.CanHandle(flowEntry));
        Assert.False(adapter.CanHandle(alertEntry));
        Assert.False(adapter.CanHandle(dnsEntry));
    }

    [Fact]
    public void CanHandle_Zeek_AcceptsTaggedAndUntaggedStats_AndRejectsNonStatsLogs()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var taggedStats = archive.Append(ZeekTaggedHealthyStatsJson, "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var untaggedStats = archive.Append(ZeekUntaggedDegradedStatsJson, "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var untaggedPeerAndMem = archive.Append("""{"ts":1795478462.0,"peer":"manager","mem":512}""", "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");

        // Non-stats Zeek logs that must be rejected.
        var taggedConn = archive.Append("""{"_log_type":"conn","ts":1795478401.5,"uid":"C123","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2","proto":"tcp","conn_state":"SF"}""", "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var untaggedConn = archive.Append("""{"ts":1795478401.5,"uid":"C124","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2","proto":"tcp","conn_state":"SF","orig_pkts":2}""", "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var untaggedDns = archive.Append("""{"ts":1795478401.5,"uid":"D123","id.orig_h":"10.0.0.1","id.resp_h":"8.8.8.8","proto":"udp","query":"example.org","trans_id":42}""", "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var clusterLogPeerOnly = archive.Append("""{"ts":1795478401.5,"peer":"worker-1","message":"connected to manager"}""", "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var captureLossLog = archive.Append("""{"ts":1795478401.5,"ts_delta":3600.0,"peer":"worker-1","percent_lost":0.01,"ack_pkts":1000,"gap_pkts":1}""", "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");

        Assert.True(adapter.CanHandle(taggedStats));
        Assert.True(adapter.CanHandle(untaggedStats));
        Assert.True(adapter.CanHandle(untaggedPeerAndMem));

        Assert.False(adapter.CanHandle(taggedConn));
        Assert.False(adapter.CanHandle(untaggedConn));
        Assert.False(adapter.CanHandle(untaggedDns));
        Assert.False(adapter.CanHandle(clusterLogPeerOnly));
        Assert.False(adapter.CanHandle(captureLossLog));
    }

    [Fact]
    public void CanHandle_AnidsShipper_RequiresKnownHealthField_AndRejectsGenericStats()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        // Valid anids-shipper health records (must have at least one known health field).
        var statsWithDrops = archive.Append("""{"timestamp":"2026-11-24T00:42:12Z","event_type":"stats","packets_dropped":0}""", "ship-01", "b1", "anids-shipper", "1.0.0", "sha256:cfg", "span-a");
        var logTypeWithQueue = archive.Append("""{"timestamp":"2026-11-24T00:42:13Z","_log_type":"stats","queue_depth":0.4}""", "ship-01", "b1", "anids-shipper", "1.0.0", "sha256:cfg", "span-a");
        var directHealthFields = archive.Append("""{"timestamp":"2026-11-24T00:42:14Z","capture_drops":5,"sensor_health_epoch":"h-1"}""", "ship-01", "b1", "anids-shipper", "1.0.0", "sha256:cfg", "span-a");

        // Non-health anids-shipper records (even with event_type/log_type == "stats") must be rejected.
        var genericStatsNoHealthField = archive.Append("""{"timestamp":"2026-11-24T00:42:15Z","event_type":"stats","cpu_usage":75,"memory_usage":60}""", "ship-01", "b1", "anids-shipper", "1.0.0", "sha256:cfg", "span-a");
        var genericLogTypeNoHealthField = archive.Append("""{"timestamp":"2026-11-24T00:42:16Z","_log_type":"stats","message":"heartbeat"}""", "ship-01", "b1", "anids-shipper", "1.0.0", "sha256:cfg", "span-a");
        var plainStartupLog = archive.Append("""{"timestamp":"2026-11-24T00:42:17Z","message":"shipper started"}""", "ship-01", "b1", "anids-shipper", "1.0.0", "sha256:cfg", "span-a");

        Assert.True(adapter.CanHandle(statsWithDrops));
        Assert.True(adapter.CanHandle(logTypeWithQueue));
        Assert.True(adapter.CanHandle(directHealthFields));

        Assert.False(adapter.CanHandle(genericStatsNoHealthField));
        Assert.False(adapter.CanHandle(genericLogTypeNoHealthField));
        Assert.False(adapter.CanHandle(plainStartupLog));
    }

    [Fact]
    public void CanHandle_RejectsUnsupportedSensorProducts_EvenWithStatsEventOrLogType()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var endpointStats = archive.Append("""{"timestamp":"2026-11-24T00:42:12Z","event_type":"stats","packets_dropped":1}""", "edr-01", "b1", "endpoint-agent", "1.0.0", "sha256:cfg", "host-a");
        var unknownVendorEventType = archive.Append("""{"timestamp":"2026-11-24T00:42:12Z","event_type":"stats","cpu":0.8}""", "other-01", "b1", "unknown-vendor", "1.0.0", "sha256:cfg", "span-a");
        var unknownVendorLogType = archive.Append("""{"ts":1795478401.5,"_log_type":"stats","pkts_dropped":2}""", "other-02", "b1", "custom-sensor", "1.0.0", "sha256:cfg", "span-a");
        var flowSensorStats = archive.Append("""{"timestamp":"2026-11-24T00:42:12Z","event_type":"stats","capture_drops":0}""", "flow-01", "b1", "anids-flow-sensor", "1.0.0", "sha256:cfg", "span-a");

        Assert.False(adapter.CanHandle(endpointStats));
        Assert.False(adapter.CanHandle(unknownVendorEventType));
        Assert.False(adapter.CanHandle(unknownVendorLogType));
        Assert.False(adapter.CanHandle(flowSensorStats));
    }

    // -------------------------------------------------------------------------
    // 2. Native counter extraction & fallback
    // -------------------------------------------------------------------------

    [Fact]
    public void Suricata_ExtractsNestedKernelDrops_AndSetsHealthyOrDegraded()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var healthyEntry = archive.Append(SuricataHealthyStatsJson, "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var degradedEntry = archive.Append(SuricataDegradedStatsJson, "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var healthyEv = adapter.Normalize(healthyEntry, "norm-1", "ep-1", 0, IngestUtc);
        var degradedEv = adapter.Normalize(degradedEntry, "norm-1", "ep-1", 0, IngestUtc);

        ContractValidator.Validate(healthyEv);
        ContractValidator.Validate(degradedEv);

        var healthyPayload = Assert.IsType<SensorHealthPayload>(healthyEv.Payload);
        Assert.Equal("healthy", healthyPayload.HealthState);
        Assert.Equal(0L, healthyPayload.CaptureDrops);
        Assert.Null(healthyPayload.PacketsDropped);
        Assert.False(healthyEv.Quality.CaptureDegraded);
        Assert.DoesNotContain("capture_drops", healthyEv.Quality.MissingReasons.Keys);
        Assert.Equal(MissingReason.not_observed, healthyEv.Quality.MissingReasons["packets_dropped"]);

        var degradedPayload = Assert.IsType<SensorHealthPayload>(degradedEv.Payload);
        Assert.Equal("degraded", degradedPayload.HealthState);
        Assert.Equal(1420L, degradedPayload.CaptureDrops);
        Assert.Null(degradedPayload.PacketsDropped);
        Assert.True(degradedEv.Quality.CaptureDegraded);
    }

    [Fact]
    public void Suricata_FallsBackToKernelIfdrops_WhenKernelDropsIsAbsent()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(SuricataIfdropsOnlyJson, "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var ev = Adapter().Normalize(entry, "norm-1", "ep-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var payload = Assert.IsType<SensorHealthPayload>(ev.Payload);
        Assert.Equal(7L, payload.CaptureDrops);
        Assert.Equal("degraded", payload.HealthState);
        Assert.True(ev.Quality.CaptureDegraded);
    }

    [Fact]
    public void Suricata_PrefersKernelDropsOverKernelIfdrops_AndNeverSumsThem()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(SuricataBothDropsJson, "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var ev = Adapter().Normalize(entry, "norm-1", "ep-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var payload = Assert.IsType<SensorHealthPayload>(ev.Payload);
        Assert.Equal(10L, payload.CaptureDrops); // Must be kernel_drops (10), never summed (13).
        Assert.Equal("degraded", payload.HealthState);
        Assert.True(ev.Quality.CaptureDegraded);
    }

    [Fact]
    public void Zeek_ExtractsPktsDropped_FromTaggedAndUntaggedStats()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var taggedEntry = archive.Append(ZeekTaggedHealthyStatsJson, "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var untaggedEntry = archive.Append(ZeekUntaggedDegradedStatsJson, "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a");

        var taggedEv = adapter.Normalize(taggedEntry, "norm-1", "ep-1", 0, IngestUtc);
        var untaggedEv = adapter.Normalize(untaggedEntry, "norm-1", "ep-1", 0, IngestUtc);

        ContractValidator.Validate(taggedEv);
        ContractValidator.Validate(untaggedEv);

        var taggedPayload = Assert.IsType<SensorHealthPayload>(taggedEv.Payload);
        Assert.Equal(0L, taggedPayload.PacketsDropped);
        Assert.Null(taggedPayload.CaptureDrops);
        Assert.Equal("healthy", taggedPayload.HealthState);
        Assert.False(taggedEv.Quality.CaptureDegraded);
        Assert.DoesNotContain("packets_dropped", taggedEv.Quality.MissingReasons.Keys);
        Assert.Equal(MissingReason.not_observed, taggedEv.Quality.MissingReasons["capture_drops"]);

        var untaggedPayload = Assert.IsType<SensorHealthPayload>(untaggedEv.Payload);
        Assert.Equal(42L, untaggedPayload.PacketsDropped);
        Assert.Null(untaggedPayload.CaptureDrops);
        Assert.Equal("degraded", untaggedPayload.HealthState);
        Assert.True(untaggedEv.Quality.CaptureDegraded);
    }

    [Fact]
    public void LegacyFlatFields_RemainBackwardCompatible_AndYieldToNativeCounters()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        const string flatSuricata = """
            {"event_type":"stats","timestamp":"2026-11-24T00:00:03Z","packets_dropped":12,"capture_drops":0,"queue_depth":0.4}
            """;
        const string flatShipper = """
            {"timestamp":"2026-11-24T00:00:04Z","pkt_drops":3,"capture_drops":1,"queue_depth":0.75,"sensor_health_epoch":"ship-ep-1"}
            """;
        const string nativeBeatsFlat = """
            {"event_type":"stats","timestamp":"2026-11-24T00:00:05Z","capture_drops":999,"stats":{"capture":{"kernel_drops":5}}}
            """;

        var suriEv = adapter.Normalize(archive.Append(flatSuricata, "s1", "b1", "suricata", "8.0.0", "h", "p1"), "n", "e", 0, IngestUtc);
        var shipEv = adapter.Normalize(archive.Append(flatShipper, "sh1", "b1", "anids-shipper", "1.0.0", "h", "p1"), "n", "e", 0, IngestUtc);
        var prefEv = adapter.Normalize(archive.Append(nativeBeatsFlat, "s1", "b1", "suricata", "8.0.0", "h", "p1"), "n", "e", 0, IngestUtc);

        var suriPayload = Assert.IsType<SensorHealthPayload>(suriEv.Payload);
        Assert.Equal(12L, suriPayload.PacketsDropped);
        Assert.Equal(0L, suriPayload.CaptureDrops);
        Assert.Equal(0.4, suriPayload.QueueDepth);
        Assert.Equal("degraded", suriPayload.HealthState);

        var shipPayload = Assert.IsType<SensorHealthPayload>(shipEv.Payload);
        Assert.Equal(3L, shipPayload.PacketsDropped);
        Assert.Equal(1L, shipPayload.CaptureDrops);
        Assert.Equal(0.75, shipPayload.QueueDepth);
        Assert.Equal("ship-ep-1", shipPayload.SensorHealthEpoch);
        Assert.Equal("degraded", shipPayload.HealthState);

        var prefPayload = Assert.IsType<SensorHealthPayload>(prefEv.Payload);
        Assert.Equal(5L, prefPayload.CaptureDrops); // Native stats.capture.kernel_drops takes precedence over flat capture_drops.
    }

    // -------------------------------------------------------------------------
    // 3. Strict parsing & Quarantine
    // -------------------------------------------------------------------------

    [Fact]
    public void Suricata_MalformedKernelDrops_QuarantinesRecord_AndDoesNotFallBackToKernelIfdrops()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string stringKernelDropsWithValidIfdrops = """
            {"timestamp":"2026-11-24T00:42:12Z","event_type":"stats","stats":{"capture":{"kernel_drops":"abc","kernel_ifdrops":2}}}
            """;
        const string negativeKernelDropsWithValidIfdrops = """
            {"timestamp":"2026-11-24T00:42:13Z","event_type":"stats","stats":{"capture":{"kernel_drops":-5,"kernel_ifdrops":2}}}
            """;

        var bad1 = archive.Append(stringKernelDropsWithValidIfdrops, "suri-01", "b1", "suricata", "8.0.0", "h", "p1");
        var bad2 = archive.Append(negativeKernelDropsWithValidIfdrops, "suri-01", "b1", "suricata", "8.0.0", "h", "p1");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var replayed = pipeline.ReplayArchive();

        Assert.Empty(replayed);
        Assert.Empty(store.GetAll());
        Assert.Equal(2, pipeline.Quarantine.Count);
        Assert.All(pipeline.Quarantine, q => Assert.Equal(nameof(FormatException), q.ErrorType));
        Assert.Contains(pipeline.Quarantine, q => q.RawRecordRef == bad1.RawRecordRef);
        Assert.Contains(pipeline.Quarantine, q => q.RawRecordRef == bad2.RawRecordRef);
    }

    [Fact]
    public void MalformedOrNegativeCountersAndStructures_QuarantineInvalidRecords_AndContinueReplay()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var badEntries = new[]
        {
            archive.Append("""{"timestamp":"2026-11-24T00:42:01Z","event_type":"stats","stats":"not-an-object"}""", "s1", "b1", "suricata", "8.0", "h", "p1"),
            archive.Append("""{"timestamp":"2026-11-24T00:42:02Z","event_type":"stats","stats":{"capture":[]}}""", "s1", "b1", "suricata", "8.0", "h", "p1"),
            archive.Append("""{"timestamp":"2026-11-24T00:42:03Z","event_type":"stats","stats":{"capture":{"kernel_drops":1.5}}}""", "s1", "b1", "suricata", "8.0", "h", "p1"),
            archive.Append("""{"_log_type":"stats","ts":1795478401.5,"pkts_dropped":-1}""", "z1", "b1", "zeek", "6.0", "h", "p1"),
            archive.Append("""{"_log_type":"stats","ts":1795478402.5,"pkts_dropped":"not-a-number"}""", "z1", "b1", "zeek", "6.0", "h", "p1"),
            archive.Append("""{"timestamp":"2026-11-24T00:42:04Z","packets_dropped":0,"queue_depth":-0.5}""", "sh1", "b1", "anids-shipper", "1.0", "h", "p1"),
            archive.Append("""{"timestamp":"2026-11-24T00:42:05Z","packets_dropped":0,"queue_depth":"high"}""", "sh1", "b1", "anids-shipper", "1.0", "h", "p1")
        };

        var validEntry = archive.Append(SuricataHealthyStatsJson, "s1", "b1", "suricata", "8.0", "h", "p1");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var replayed = pipeline.ReplayArchive();

        var ok = Assert.Single(replayed);
        Assert.Equal(validEntry.RawRecordRef, ok.RawRecordRef);
        Assert.Single(store.GetAll());

        Assert.Equal(badEntries.Length, pipeline.Quarantine.Count);
        Assert.All(pipeline.Quarantine, q => Assert.Equal(nameof(FormatException), q.ErrorType));
    }

    // -------------------------------------------------------------------------
    // 4. HealthState & MissingReasons
    // -------------------------------------------------------------------------

    [Fact]
    public void HealthStateAndMissingReasons_DistinguishZeroFromNull_AndQueueDepthAloneIsUnknown()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        const string suriNoDropCounters = """
            {"timestamp":"2026-11-24T00:42:10Z","event_type":"stats","stats":{"uptime":60}}
            """;
        const string shipperQueueDepthOnly = """
            {"timestamp":"2026-11-24T00:42:11Z","queue_depth":0.25}
            """;
        const string shipperZeroDrops = """
            {"timestamp":"2026-11-24T00:42:12Z","packets_dropped":0}
            """;

        var noCountersEv = adapter.Normalize(archive.Append(suriNoDropCounters, "s1", "b1", "suricata", "8.0", "h", "p1"), "n", "e", 0, IngestUtc);
        var queueOnlyEv = adapter.Normalize(archive.Append(shipperQueueDepthOnly, "sh1", "b1", "anids-shipper", "1.0", "h", "p1"), "n", "e", 0, IngestUtc);
        var zeroDropsEv = adapter.Normalize(archive.Append(shipperZeroDrops, "sh1", "b1", "anids-shipper", "1.0", "h", "p1"), "n", "e", 0, IngestUtc);

        var noCountersPayload = Assert.IsType<SensorHealthPayload>(noCountersEv.Payload);
        Assert.Equal("unknown", noCountersPayload.HealthState);
        Assert.Null(noCountersPayload.PacketsDropped);
        Assert.Null(noCountersPayload.CaptureDrops);
        Assert.False(noCountersEv.Quality.CaptureDegraded);
        Assert.Equal(MissingReason.not_observed, noCountersEv.Quality.MissingReasons["packets_dropped"]);
        Assert.Equal(MissingReason.not_observed, noCountersEv.Quality.MissingReasons["capture_drops"]);

        var queueOnlyPayload = Assert.IsType<SensorHealthPayload>(queueOnlyEv.Payload);
        Assert.Equal("unknown", queueOnlyPayload.HealthState);
        Assert.Equal(0.25, queueOnlyPayload.QueueDepth);
        Assert.False(queueOnlyEv.Quality.CaptureDegraded);
        Assert.Equal(MissingReason.not_observed, queueOnlyEv.Quality.MissingReasons["packets_dropped"]);
        Assert.Equal(MissingReason.not_observed, queueOnlyEv.Quality.MissingReasons["capture_drops"]);

        var zeroDropsPayload = Assert.IsType<SensorHealthPayload>(zeroDropsEv.Payload);
        Assert.Equal("healthy", zeroDropsPayload.HealthState);
        Assert.Equal(0L, zeroDropsPayload.PacketsDropped);
        Assert.False(zeroDropsEv.Quality.CaptureDegraded);
        Assert.DoesNotContain("packets_dropped", zeroDropsEv.Quality.MissingReasons.Keys);
        Assert.Equal(MissingReason.not_observed, zeroDropsEv.Quality.MissingReasons["capture_drops"]);
    }

    // -------------------------------------------------------------------------
    // 5. SourceRecordId, EventId, and retry behavior
    // -------------------------------------------------------------------------

    [Fact]
    public void FallbackIdentity_UsesOriginalRawRecordHash_PreventsSameMillisecondCollisions_AndDeduplicatesRetries()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // Two distinct Suricata stats records in the exact same millisecond.
        const string sameMsRecord1 = """
            {"timestamp":"2026-11-24T00:42:12.500Z","event_type":"stats","stats":{"uptime":120,"capture":{"kernel_drops":0}}}
            """;
        const string sameMsRecord2 = """
            {"timestamp":"2026-11-24T00:42:12.500Z","event_type":"stats","stats":{"uptime":120,"capture":{"kernel_drops":5}}}
            """;

        var e1 = archive.Append(sameMsRecord1, "suri-01", "b1", "suricata", "8.0.0", "h", "p1");
        var e2 = archive.Append(sameMsRecord2, "suri-01", "b1", "suricata", "8.0.0", "h", "p1");
        var e1Retry = archive.Append(sameMsRecord1, "suri-01", "b1", "suricata", "8.0.0", "h", "p1");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var replayed = pipeline.ReplayArchive();

        Assert.Equal(3, replayed.Count);
        Assert.Equal(2, store.GetAll().Count);
        Assert.Equal(1, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Empty(pipeline.Quarantine);

        var ev1 = replayed[0];
        var ev2 = replayed[1];
        var ev1Retry = replayed[2];

        Assert.Contains(e1.RawRecordHash, ev1.Identity.SourceRecordId, StringComparison.Ordinal);
        Assert.DoesNotContain(ev1.Time.EventTime.ToUnixTimeMilliseconds().ToString(), ev1.Identity.SourceRecordId, StringComparison.Ordinal);

        Assert.NotEqual(ev1.Identity.SourceRecordId, ev2.Identity.SourceRecordId);
        Assert.NotEqual(ev1.EventId, ev2.EventId);

        Assert.Equal(ev1.Identity.SourceRecordId, ev1Retry.Identity.SourceRecordId);
        Assert.Equal(ev1.EventId, ev1Retry.EventId);
    }

    [Fact]
    public void NativeRecordId_WhenProvided_IsPreservedVerbatim_AndBlankFallsBackToRawRecordHash()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var withNativeId = archive.Append(
            SuricataHealthyStatsJson, "suri-01", "b1", "suricata", "8.0.0", "h", "p1",
            nativeRecordId: "sensor-health-native-99");
        var withBlankNativeId = archive.Append(
            SuricataHealthyStatsJson, "suri-01", "b1", "suricata", "8.0.0", "h", "p1",
            nativeRecordId: "   ");

        var evNative = adapter.Normalize(withNativeId, "n", "e", 0, IngestUtc);
        var evBlank = adapter.Normalize(withBlankNativeId, "n", "e", 0, IngestUtc);

        Assert.Equal("sensor-health-native-99", evNative.Identity.SourceRecordId);
        Assert.Equal(
            CanonicalEvent.BuildRetrySafeEventId(evNative.Source, "sensor-health-native-99", EventType.sensor_health),
            evNative.EventId);

        Assert.Contains(withBlankNativeId.RawRecordHash, evBlank.Identity.SourceRecordId, StringComparison.Ordinal);
    }
}
