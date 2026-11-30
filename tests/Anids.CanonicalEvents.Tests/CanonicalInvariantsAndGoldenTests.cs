using System.Security.Cryptography;
using System.Text;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class CanonicalInvariantsAndGoldenTests
{
    private static ISensorAdapter[] AllAdapters() =>
    [
        new EarlyFlowSnapshotAdapter(),
        new DnsTransactionAdapter(),
        new TlsObservationAdapter(),
        new ZeekConnAdapter(),
        new SuricataEveAlertAdapter(),
        new SensorHealthAdapter(),
        new EndpointTelemetryAdapter(),
        new SuricataEveFlowAdapter()
    ];

    [Fact]
    public void ContractValidator_EnforcesByteLayerAndTimestampInvariants_AndAllowsTruncatedOrSkewedSensors()
    {
        var t0 = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var source = new SourceProvenance("s1", "b1", "zeek", "6.0", "sha256:cfg", "span-a");
        var validEv = new CanonicalEvent(
            SchemaName: ContractVersions.CanonicalSchemaName,
            SchemaVersion: ContractVersions.CanonicalSchemaVersion,
            EventType: EventType.flow_summary,
            EventId: CanonicalEvent.BuildRetrySafeEventId(source, "f1", EventType.flow_summary),
            Identity: new EventIdentity("norm", "e1", "f1"),
            Source: source,
            Time: new EventTimestamps(t0, t0.AddSeconds(1), t0.AddSeconds(2), t0.AddSeconds(1)),
            Correlation: new CorrelationMetadata("f1", null, 0, "span-a"),
            Network: new NetworkContext("tcp", "192.0.2.10", 50000, "198.51.100.20", 443, Direction.initiator_to_responder, true, new NetworkAccounting(10, 7340, 6770, 7704)),
            Payload: new FlowSummaryPayload(FlowStage.final, 1.0, "SF", "ShADadFf", true, "tls", t0.AddSeconds(-1), t0),
            Quality: new ObservationQuality(false, false, 0, null, new Dictionary<string, MissingReason>()),
            RawRecordRef: "archive://s1/2026/11/30/record-000001",
            RawRecordHash: "sha256:abc");

        ContractValidator.Validate(validEv);

        // 1. wire_bytes < l3_bytes must be rejected when not truncated.
        var badWireVsL3 = validEv with
        {
            Network = validEv.Network with { Accounting = new NetworkAccounting(10, 7340, 6770, 6770) }
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(badWireVsL3));

        // 2. l3_bytes < l4_payload_bytes must be rejected when not truncated.
        var badL3VsL4 = validEv with
        {
            Network = validEv.Network with { Accounting = new NetworkAccounting(10, 6000, 6770, null) }
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(badL3VsL4));

        // 3. wire_bytes < l4_payload_bytes with l3_bytes == null must be rejected when not truncated.
        var badWireVsL4Only = validEv with
        {
            Network = validEv.Network with { Accounting = new NetworkAccounting(10, null, 6770, 5000) }
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(badWireVsL4Only));

        // 4. Truncated captures are allowed to have captured wire_bytes smaller than reported L4 bytes.
        var truncatedOk = badWireVsL4Only with
        {
            Quality = badWireVsL4Only.Quality with { Truncated = true }
        };
        ContractValidator.Validate(truncatedOk);

        // 5. ingest_time < archived_time must be rejected.
        var badArchivedOrder = validEv with
        {
            Time = new EventTimestamps(t0, t0.AddSeconds(1), t0.AddSeconds(1), t0.AddSeconds(5))
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(badArchivedOrder));

        // 6. Delayed ingestion (hours later) and future sensor clock skew (EventTime > IngestTime) are accepted by ContractValidator.
        var delayedIngest = validEv with
        {
            Time = new EventTimestamps(t0, t0.AddSeconds(1), t0.AddHours(2), t0.AddSeconds(1))
        };
        ContractValidator.Validate(delayedIngest);

        var skewedSensor = validEv with
        {
            Time = new EventTimestamps(t0.AddMinutes(3), t0.AddMinutes(3), t0.AddSeconds(2), t0.AddSeconds(1))
        };
        ContractValidator.Validate(skewedSensor);
    }

    [Fact]
    public void Pipeline_PopulatesArchivedTimeFromArchiveEntry_AcrossLiveAndReplay()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var archivedAt = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        var ingestAt = archivedAt.AddSeconds(15);

        var entry = archive.Append(
            """{"_log_type":"conn","ts":1795480930.200,"uid":"C-time-1","id.orig_h":"192.0.2.10","id.orig_p":51432,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.0,"orig_bytes":100,"resp_bytes":200,"orig_ip_bytes":140,"resp_ip_bytes":240,"orig_pkts":2,"resp_pkts":2,"conn_state":"SF","history":"ShADadFf"}""",
            "zeek-01", "b1", "zeek", "6.0", "sha256:cfg", "span-uplink-a",
            archiveTimestampUtc: archivedAt);

        var livePipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);
        var liveEv = livePipeline.ProcessArchiveEntry(entry, ingestAt).Event;
        Assert.Equal(entry.ArchivedAtUtc.ToUniversalTime(), liveEv.Time.ArchivedTime);
        Assert.Equal(ingestAt, liveEv.Time.IngestTime);

        var replayPipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);
        var replayed = replayPipeline.ReplayArchive(ingestAt.AddMinutes(5));
        Assert.Single(replayed);
        Assert.Equal(entry.ArchivedAtUtc.ToUniversalTime(), replayed[0].Time.ArchivedTime);
        Assert.Equal(ingestAt.AddMinutes(5), replayed[0].Time.IngestTime);
    }

    [Fact]
    public void Pipeline_DegradesInconsistentWireBytesToNullWithInconsistentSource_WithoutLeakingToExporters()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);

        // wire_bytes_seen (500) < l3_bytes_seen (1240) and < l4_payload_bytes_seen (810) -> inconsistent_source!
        var inconsistentEntry = archive.Append(
            """{"native_flow_id":"f-bad-wire","event_time":"2026-11-24T00:42:10.250Z","observed_time":"2026-11-24T00:42:10.255Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"wire_bytes_seen":500,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false,"app_protocol":"tls"}""",
            "sensor-01", "b1", "anids-flow-sensor", "0.1.0", "sha256:cfg", "span-uplink-a");

        var ev = pipeline.ProcessArchiveEntry(inconsistentEntry, DateTimeOffset.UtcNow).Event;

        Assert.Null(ev.Network.Accounting.WireBytes);
        Assert.Equal(1240L, ev.Network.Accounting.L3Bytes);
        Assert.Equal(810L, ev.Network.Accounting.L4PayloadBytes);
        Assert.Equal(MissingReason.inconsistent_source, ev.Quality.MissingReasons["wire_bytes"]);

        // Exporters use trusted L3Bytes (1240) and never leak the discarded 500 wire_bytes.
        var ocsf = OcsfMapper.ToOcsfRecord(ev);
        Assert.Equal(1240L, ((Dictionary<string, object?>)ocsf["traffic"]!)["bytes"]);
        var ecs = EcsMapper.ToEcsDocument(ev);
        Assert.Equal(1240L, ((Dictionary<string, object?>)ecs["network"]!)["bytes"]);
        Assert.Null(((Dictionary<string, object?>)ecs["anids"]!)["wire_bytes"]);
    }

    [Theory]
    [InlineData("""{"timestamp":"2026-11-24T00:42:10.120Z","pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""")]
    [InlineData("""{"timestamp":"2026-11-24T00:42:10.120Z","host_id":null,"pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""")]
    [InlineData("""{"timestamp":"2026-11-24T00:42:10.120Z","host_id":"","pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""")]
    [InlineData("""{"timestamp":"2026-11-24T00:42:10.120Z","host_id":"   ","pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""")]
    public void EndpointTelemetryAdapter_RejectsAndQuarantinesMissingOrBlankHostId(string badJson)
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);

        var entry = archive.Append(badJson, "edr-42", "b1", "endpoint-agent", "2.3.0", "sha256:cfg", "span-uplink-a");

        Assert.Throws<FormatException>(() => pipeline.ProcessArchiveEntry(entry, DateTimeOffset.UtcNow));
        Assert.False(pipeline.TryProcessArchiveEntry(entry, out _, DateTimeOffset.UtcNow));
        Assert.Single(pipeline.Quarantine);
        Assert.Equal(nameof(FormatException), pipeline.Quarantine[0].ErrorType);
    }

    [Fact]
    public void MissingReasons_DistinguishesSuricataSourceOmitted_FromZeekNotObserved_AndPreservesExplicitReasons()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);

        // Suricata TLS omitting cipher and session_resumed -> source_omitted.
        var suriTls = pipeline.ProcessArchiveEntry(archive.Append(
            """{"timestamp":"2026-11-24T00:42:10.400Z","flow_id":10,"event_type":"tls","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"example.org","alpn":"h2"}}""",
            "suri-01", "b1", "suricata", "8.0", "sha256:cfg", "span-uplink-a"), DateTimeOffset.UtcNow).Event;
        Assert.Equal(MissingReason.source_omitted, suriTls.Quality.MissingReasons["cipher_suite"]);
        Assert.Equal(MissingReason.source_omitted, suriTls.Quality.MissingReasons["resumed"]);

        // Zeek TLS omitting cipher and resumed -> not_observed (and ECH preserves encrypted_or_hidden on sni).
        var zeekTls = pipeline.ProcessArchiveEntry(archive.Append(
            """{"_log_type":"ssl","ts":1795946400.0,"uid":"Z-ech","id.orig_h":"192.0.2.10","id.orig_p":50000,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv13","client_extensions":[65037]}""",
            "zeek-01", "b1", "zeek", "6.0", "sha256:cfg", "span-uplink-a"), DateTimeOffset.UtcNow).Event;
        Assert.Equal(MissingReason.not_observed, zeekTls.Quality.MissingReasons["cipher_suite"]);
        Assert.Equal(MissingReason.not_observed, zeekTls.Quality.MissingReasons["resumed"]);
        Assert.Equal(MissingReason.encrypted_or_hidden, zeekTls.Quality.MissingReasons["sni"]);

        // FlowSnapshot preserves explicit not_yet_available for sni/alpn/ja4.
        var snap = pipeline.ProcessArchiveEntry(archive.Append(
            """{"native_flow_id":"f-snap","event_time":"2026-11-24T00:42:10.250Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false,"app_protocol":"tls"}""",
            "sensor-01", "b1", "anids-flow-sensor", "0.1.0", "sha256:cfg", "span-uplink-a"), DateTimeOffset.UtcNow).Event;
        Assert.Equal(MissingReason.not_yet_available, snap.Quality.MissingReasons["sni"]);
        Assert.Equal(MissingReason.not_yet_available, snap.Quality.MissingReasons["alpn"]);
        Assert.Equal(MissingReason.not_yet_available, snap.Quality.MissingReasons["ja4"]);
        Assert.Equal(MissingReason.not_observed, snap.Quality.MissingReasons["wire_bytes"]);
    }

    [Fact]
    public void GoldenMatrix_AllEightDemoEventTypes_MatchExpectedEcsOtelOcsfAndRoundTripInvariants()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);

        var specs = new (
            string Label,
            string Product,
            string SensorId,
            string RawJson,
            string EcsKind,
            string[] EcsCategory,
            string[] EcsType,
            string EcsAction,
            string EcsDataset,
            string OtelEventName,
            int OtelSeverityNum,
            string OtelTransport,
            string? OtelAppProto,
            int? ExpectedOcsfClassUid)[]
        {
            (
                "zeek_conn", "zeek", "zeek-01",
                """{"_log_type":"conn","ts":1795480930.200,"uid":"C9m1","id.orig_h":"192.0.2.10","id.orig_p":51432,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.85,"orig_bytes":1850,"resp_bytes":4920,"orig_ip_bytes":2100,"resp_ip_bytes":5240,"orig_pkts":14,"resp_pkts":12,"conn_state":"SF","history":"ShADadFf"}""",
                "event", ["network"], ["connection"], "flow_summary", "zeek.conn",
                "anids.flow_summary", 9, "tcp", "tls", 4001
            ),
            (
                "zeek_dns", "zeek", "zeek-01",
                """{"_log_type":"dns","ts":1795480929.900,"uid":"Cdns1","id.orig_h":"192.0.2.10","id.orig_p":54000,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":4211,"query":"example.org","qtype_name":"A","rcode_name":"NOERROR","answers":["198.51.100.20"]}""",
                "event", ["network"], ["connection"], "dns_transaction", "zeek.dns",
                "anids.dns_transaction", 9, "udp", "dns", 4003
            ),
            (
                "endpoint_socket", "endpoint-agent", "edr-42",
                """{"timestamp":"2026-11-24T00:42:10.120Z","host_id":" workstation-42 ","pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""",
                "event", ["network", "process"], ["connection"], "connect", "endpoint-agent.socket",
                "anids.endpoint_socket", 9, "tcp", null, 4001
            ),
            (
                "suricata_tls", "suricata", "suricata-01",
                """{"timestamp":"2026-11-24T00:42:10.400Z","flow_id":9876543210,"event_type":"tls","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"example.org","alpn":"h2","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"}}""",
                "event", ["network"], ["connection"], "tls_observation", "suricata.tls",
                "anids.tls_observation", 9, "tcp", "tls", 4001
            ),
            (
                "suricata_flow", "suricata", "suricata-01",
                """{"timestamp":"2026-11-24T00:42:12.000Z","flow_id":9876543210,"event_type":"flow","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":14,"pkts_toclient":12,"bytes_toserver":2296,"bytes_toclient":5408,"age":1.8,"state":"established"}}""",
                "event", ["network"], ["connection"], "flow_summary", "suricata.flow",
                "anids.flow_summary", 9, "tcp", "tls", 4001
            ),
            (
                "suricata_alert", "suricata", "suricata-01",
                """{"timestamp":"2026-11-24T00:42:11.100Z","flow_id":9876543210,"event_type":"alert","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"signature_id":2028000,"signature":"ET POLICY Suspicious TLS Handshake","category":"Potentially Bad Traffic","severity":2,"rev":1}}""",
                "alert", ["intrusion_detection"], ["indicator"], "signature_alert", "suricata.alert",
                "anids.signature_alert", 13, "tcp", "tls", 2004
            ),
            (
                "flow_snapshot", "anids-flow-sensor", "sensor-01",
                """{"native_flow_id":"flow-abc","event_time":"2026-11-24T00:42:10.250Z","observed_time":"2026-11-24T00:42:10.255Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false,"app_protocol":"ssl"}""",
                "event", ["network"], ["connection"], "flow_snapshot", "anids-flow-sensor.flow_snapshot",
                "anids.flow_snapshot", 9, "tcp", "tls", 4001
            ),
            (
                "sensor_health", "suricata", "suricata-01",
                """{"timestamp":"2026-11-24T00:42:12.500Z","event_type":"stats","stats":{"uptime":120,"capture":{"kernel_packets":15420,"kernel_drops":0}}}""",
                "event", ["network"], ["info"], "sensor_health", "suricata.stats",
                "anids.sensor_health", 9, "none", null, null
            )
        };

        foreach (var s in specs)
        {
            var entry = archive.Append(s.RawJson, s.SensorId, "b1", s.Product, "1.0.0", "sha256:cfg", "span-uplink-a");
            var ev = pipeline.ProcessArchiveEntry(entry, DateTimeOffset.UtcNow).Event;

            // Round-trip RawRecordHash & ArchivedTime invariants on every event.
            var expectedRawHash = $"sha256:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(entry.RawJson))).ToLowerInvariant()}";
            Assert.Equal(expectedRawHash, ev.RawRecordHash);
            Assert.Equal(entry.ArchivedAtUtc.ToUniversalTime(), ev.Time.ArchivedTime);

            if (s.Label == "endpoint_socket")
            {
                Assert.Equal("host:workstation-42", ev.Source.ObservationPoint);
                Assert.Equal("host:workstation-42", ev.Correlation.ObservationDomain);
                Assert.Equal("workstation-42", Assert.IsType<EndpointSocketPayload>(ev.Payload).HostId);
            }

            if (ev.Network.SrcIp is not null && ev.Network.DstIp is not null)
            {
                var expectedCid = CommunityIdCalculator.Compute(ev.Network.SrcIp, ev.Network.SrcPort, ev.Network.DstIp, ev.Network.DstPort, ev.Network.IpProtocol, 0);
                Assert.Equal(expectedCid, ev.Correlation.CommunityId);
            }

            // ECS golden assertions.
            var ecs = EcsMapper.ToEcsDocument(ev);
            var ecsEv = (Dictionary<string, object?>)ecs["event"]!;
            Assert.Equal(s.EcsKind, ecsEv["kind"]);
            Assert.Equal(s.EcsCategory, (string[])ecsEv["category"]!);
            Assert.Equal(s.EcsType, (string[])ecsEv["type"]!);
            Assert.Equal(s.EcsAction, ecsEv["action"]);
            Assert.Equal(s.EcsDataset, ecsEv["dataset"]);

            // OTel golden assertions.
            var otel = OpenTelemetryMapper.ToOtelLogRecord(ev);
            var otelAttrs = (Dictionary<string, object?>)otel["Attributes"]!;
            Assert.Equal(s.OtelEventName, otel["EventName"]);
            Assert.Equal(s.OtelSeverityNum, otel["SeverityNumber"]);
            Assert.Equal((ev.Time.IngestTime.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100L, otel["ObservedTimestamp"]);
            Assert.Equal(s.OtelTransport, otelAttrs["network.transport"]);
            if (s.OtelAppProto is null)
                Assert.False(otelAttrs.ContainsKey("network.protocol.name"));
            else
                Assert.Equal(s.OtelAppProto, otelAttrs["network.protocol.name"]);

            // OCSF golden assertions.
            var ocsfMapped = OcsfMapper.TryToOcsfRecord(ev, out var ocsf);
            if (s.ExpectedOcsfClassUid.HasValue)
            {
                Assert.True(ocsfMapped);
                Assert.Equal(s.ExpectedOcsfClassUid.Value, ocsf!["class_uid"]);
            }
            else
            {
                Assert.False(ocsfMapped);
                Assert.Null(ocsf);
            }
        }
    }
}
