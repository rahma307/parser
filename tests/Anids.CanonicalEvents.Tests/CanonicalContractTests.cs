using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Features;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Streaming;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class CanonicalContractTests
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
    public void CommunityId_IsDirectionIndependent()
    {
        var forward = CommunityIdCalculator.Compute("192.0.2.10", 51432, "198.51.100.20", 443, "tcp", seed: 0);
        var reverse = CommunityIdCalculator.Compute("198.51.100.20", 443, "192.0.2.10", 51432, "tcp", seed: 0);

        Assert.NotNull(forward);
        Assert.Equal(forward, reverse);
        Assert.StartsWith("1:", forward);
    }

    [Fact]
    public void PersistentArchive_SupportsReplayRetentionAndAccessControl()
    {
        var path = Path.Combine(Path.GetTempPath(), $"anids-test-{Guid.NewGuid():N}.ndjson");
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archiveStore = TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, new RetentionPolicy(TimeSpan.FromDays(1)));
            var ingestor = auth.OpenSession(archiveStore, ArchiveRole.Ingestor, "ingestor-1");
            var analyst = auth.OpenSession(archiveStore, ArchiveRole.Analyst, "analyst-1");
            var admin = auth.OpenSession(archiveStore, ArchiveRole.Admin, "admin-1");

            var now = auth.TimeProvider.GetUtcNow();
            var oldTime = now.AddDays(-5);
            var recentTime = now;

            var eOld = ingestor.Append("""{"a":1}""", "s1", "b1", "zeek", "6.0", "sha256:1", "span-a", archiveTimestampUtc: oldTime);
            var eNew = ingestor.Append("""{"a":2}""", "s1", "b1", "zeek", "6.0", "sha256:1", "span-a", archiveTimestampUtc: recentTime);

            Assert.True(eOld.VerifyIntegrity());
            Assert.Throws<UnauthorizedAccessException>(() => analyst.PurgeExpired(now));
            Assert.Equal(2, analyst.ReplayAll().Count);

            var purged = admin.PurgeExpired(now);
            Assert.Equal(1, purged);
            Assert.Single(analyst.ReplayAll());
            Assert.NotNull(analyst.GetByRef(eNew.RawRecordRef));
        }
        finally
        {
            foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp" })
                if (File.Exists(p)) File.Delete(p);
        }
    }

    [Fact]
    public void AllAdapters_NormalizeDistinctEventGrains()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        var entries = new[]
        {
            archive.Append("""{"_log_type":"dns","ts":1795478401.250,"uid":"u1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"example.com","qtype_name":"A","rcode_name":"NOERROR","trans_id":7}""", "z1", "e1", "zeek", "6.0", "h", "p1"),
            archive.Append("""{"event_type":"tls","timestamp":"2026-11-24T00:00:02Z","flow_id":100,"src_ip":"10.0.0.1","src_port":5555,"dest_ip":"1.1.1.1","dest_port":443,"proto":"tcp","tls":{"version":"TLS 1.3","sni":"example.com","ja4":"ja4val"}}""", "s1", "e1", "suricata", "8.0", "h", "p1"),
            archive.Append("""{"event_type":"flow","timestamp":"2026-11-24T00:00:02.500Z","flow_id":100,"src_ip":"10.0.0.1","src_port":5555,"dest_ip":"1.1.1.1","dest_port":443,"proto":"tcp","app_proto":"tls","flow":{"pkts_toserver":4,"pkts_toclient":5,"bytes_toserver":500,"bytes_toclient":1200,"age":1.5,"state":"closed"}}""", "s1", "e1", "suricata", "8.0", "h", "p1"),
            archive.Append("""{"event_type":"stats","timestamp":"2026-11-24T00:00:03Z","packets_dropped":12,"capture_drops":0,"queue_depth":0.4}""", "s1", "e1", "suricata", "8.0", "h", "p1"),
            archive.Append("""{"timestamp":"2026-11-24T00:00:04Z","host_id":"h1","pid":99,"process_name":"python","src_ip":"10.0.0.1","src_port":5555,"dst_ip":"1.1.1.1","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""", "edr1", "e1", "endpoint-agent", "1.0", "h", "p1")
        };

        foreach (var e in entries) pipeline.ProcessArchiveEntry(e);

        var types = store.GetAll().Select(e => e.EventType).ToHashSet();
        Assert.Contains(EventType.dns_transaction, types);
        Assert.Contains(EventType.tls_observation, types);
        Assert.Contains(EventType.flow_summary, types);
        Assert.Contains(EventType.sensor_health, types);
        Assert.Contains(EventType.endpoint_socket, types);
    }

    [Fact]
    public void ReplayAcrossNormalizerRestarts_ProducesSameEventIdAndDeduplicates()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var entry = archive.Append(
            """{"uid":"C123","ts":1795478401.5,"id.orig_h":"10.0.0.1","id.orig_p":12345,"id.resp_h":"10.0.0.2","id.resp_p":443,"proto":"tcp","orig_bytes":100,"resp_bytes":200,"orig_pkts":2,"resp_pkts":3}""",
            "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a"
        );

        var pipelineRun1 = new CanonicalNormalizationPipeline(archive, store, AllAdapters(), producerId: "norm-1", producerEpoch: "epoch-1");
        var pipelineRun2 = new CanonicalNormalizationPipeline(archive, store, AllAdapters(), producerId: "norm-1", producerEpoch: "epoch-2");

        var (inserted1, ev1) = pipelineRun1.ProcessArchiveEntry(entry);
        var (inserted2, ev2) = pipelineRun2.ProcessArchiveEntry(entry);

        Assert.True(inserted1);
        Assert.False(inserted2);
        Assert.Equal(ev1.EventId, ev2.EventId);
        Assert.Null(ev1.Quality.MissedBytes); // Must not coerce missing missed_bytes to 0
        Assert.Equal(MissingReason.not_observed, ev1.Quality.MissingReasons["missed_bytes"]);
    }

    [Fact]
    public void BoundedLatenessRouter_RoutesTooLateEvents()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var router = new BoundedLatenessRouter(watermarkLag: TimeSpan.FromSeconds(5), allowedLateness: TimeSpan.FromSeconds(10));

        var t0 = archive.Append("""{"event_type":"stats","timestamp":"2026-11-24T00:01:00Z","packets_dropped":0}""", "s1", "e1", "suricata", "8.0", "h", "p1");
        var tLateAllowed = archive.Append("""{"event_type":"stats","timestamp":"2026-11-24T00:00:50Z","packets_dropped":0}""", "s1", "e1", "suricata", "8.0", "h", "p1");
        var tTooLate = archive.Append("""{"event_type":"stats","timestamp":"2026-11-24T00:00:10Z","packets_dropped":0}""", "s1", "e1", "suricata", "8.0", "h", "p1");

        var (_, ev0) = pipeline.ProcessArchiveEntry(t0);
        var (_, evAllowed) = pipeline.ProcessArchiveEntry(tLateAllowed);
        var (_, evTooLate) = pipeline.ProcessArchiveEntry(tTooLate);

        Assert.Equal(LatenessDisposition.OnTime, router.Evaluate(ev0).Disposition);
        Assert.Equal(LatenessDisposition.AllowedLate, router.Evaluate(evAllowed).Disposition);
        Assert.Equal(LatenessDisposition.TooLateRouted, router.Evaluate(evTooLate).Disposition);
        Assert.Single(router.LateEventStream);
        Assert.Equal(1, router.OnTimeCount);
        Assert.Equal(1, router.AllowedLateCount);
        Assert.Equal(1, router.TooLateCount);
    }

    [Fact]
    public void StatefulFeatureEngine_AndInterchangeMappers_WorkEndToEnd()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));

        var entry = archive.Append(
            """{"native_flow_id":"f1","event_time":"2026-11-24T00:42:10.250Z","src_ip":"192.0.2.10","src_port":50001,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":5,"l4_payload_bytes_seen":1200,"snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false}""",
            "sensor-01", "boot-1", "anids-flow-sensor", "0.1.0", "sha256:abc", "span-a"
        );

        var (_, ev) = pipeline.ProcessArchiveEntry(entry);
        var (sup, unsup) = engine.UpdateAndExtract(ev);

        Assert.Equal(1200.0, sup.ImputedValues[0]);
        Assert.Equal(1, sup.PresenceBits[0]);
        Assert.Equal(0, sup.PresenceBits[4]); // sni_len missing
        Assert.Equal(MissingReason.not_yet_available, unsup.ValidityReasons[4]);

        var ecs = EcsMapper.ToEcsDocument(ev);
        var otel = OpenTelemetryMapper.ToOtelLogRecord(ev);
        var ocsf = OcsfMapper.ToOcsfRecord(ev);

        Assert.True(ecs.ContainsKey("@timestamp"));
        Assert.True(otel.ContainsKey("ObservedTimestamp"));
        Assert.Equal(4001, ocsf["class_uid"]);
    }
}