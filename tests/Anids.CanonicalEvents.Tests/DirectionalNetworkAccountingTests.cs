using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class DirectionalNetworkAccountingTests
{
    private static readonly DateTimeOffset ArchivedUtc = DateTimeOffset.Parse("2026-11-29T10:15:00Z");
    private static readonly DateTimeOffset IngestUtc = DateTimeOffset.Parse("2026-11-29T10:15:05Z");

    [Fact]
    public void ZeekConn_BidirectionalFlow_PreservesDirectionalAndTotalCounters()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "_log_type": "conn",
              "ts": 1795860600.0,
              "uid": "CzeekBiDir01",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 51432,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 443,
              "proto": "tcp",
              "service": "ssl",
              "duration": 1.85,
              "orig_bytes": 1850,
              "resp_bytes": 4920,
              "orig_ip_bytes": 2100,
              "resp_ip_bytes": 5240,
              "orig_pkts": 14,
              "resp_pkts": 12,
              "conn_state": "SF",
              "history": "ShADadFf"
            }
            """;

        var entry = archive.Append(json, "zeek-01", "b1", "zeek", "7.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = new ZeekConnAdapter().Normalize(entry, "p1", "e1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var acc = ev.Network.Accounting;
        Assert.Equal(26L, acc.Packets);
        Assert.Equal(7340L, acc.L3Bytes);
        Assert.Equal(6770L, acc.L4PayloadBytes);
        Assert.Null(acc.WireBytes);

        Assert.Equal(14L, acc.OrigPackets);
        Assert.Equal(12L, acc.RespPackets);
        Assert.Equal(2100L, acc.OrigL3Bytes);
        Assert.Equal(5240L, acc.RespL3Bytes);
        Assert.Equal(1850L, acc.OrigL4PayloadBytes);
        Assert.Equal(4920L, acc.RespL4PayloadBytes);
        Assert.Null(acc.OrigWireBytes);
        Assert.Null(acc.RespWireBytes);

        Assert.DoesNotContain("orig_packets", ev.Quality.MissingReasons.Keys);
        Assert.DoesNotContain("resp_packets", ev.Quality.MissingReasons.Keys);
        Assert.DoesNotContain("orig_l3_bytes", ev.Quality.MissingReasons.Keys);
        Assert.DoesNotContain("resp_l3_bytes", ev.Quality.MissingReasons.Keys);
        Assert.DoesNotContain("orig_l4_payload_bytes", ev.Quality.MissingReasons.Keys);
        Assert.DoesNotContain("resp_l4_payload_bytes", ev.Quality.MissingReasons.Keys);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["orig_wire_bytes"]);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["resp_wire_bytes"]);
    }

    [Fact]
    public void ZeekConn_OneSidedS0Scan_PreservesOrigCountersAndKeepsTotalsNull()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "_log_type": "conn",
              "ts": 1795860601.0,
              "uid": "CzeekScanS0",
              "id.orig_h": "192.0.2.50",
              "id.orig_p": 49152,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 22,
              "proto": "tcp",
              "orig_ip_bytes": 60,
              "orig_pkts": 1,
              "conn_state": "S0",
              "history": "S"
            }
            """;

        var entry = archive.Append(json, "zeek-01", "b1", "zeek", "7.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = new ZeekConnAdapter().Normalize(entry, "p1", "e1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var acc = ev.Network.Accounting;
        // Totals remain null when responder counters are absent (preserving v1.1 semantics).
        Assert.Null(acc.Packets);
        Assert.Null(acc.L3Bytes);
        Assert.Null(acc.L4PayloadBytes);

        // Originator counters must NEVER be nulled out when responder fields are missing.
        Assert.Equal(1L, acc.OrigPackets);
        Assert.Null(acc.RespPackets);
        Assert.Equal(60L, acc.OrigL3Bytes);
        Assert.Null(acc.RespL3Bytes);
        Assert.Null(acc.OrigL4PayloadBytes);
        Assert.Null(acc.RespL4PayloadBytes);

        Assert.DoesNotContain("orig_packets", ev.Quality.MissingReasons.Keys);
        Assert.DoesNotContain("orig_l3_bytes", ev.Quality.MissingReasons.Keys);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["resp_packets"]);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["resp_l3_bytes"]);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["packets"]);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["l3_bytes"]);
    }

    [Fact]
    public void ZeekConn_AsymmetricExfiltrationVsDownload_PreservesDirectionThroughJsonRoundTrip()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string exfilJson = """
            {
              "_log_type": "conn",
              "ts": 1795860610.0,
              "uid": "CzeekExfil01",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 55000,
              "id.resp_h": "198.51.100.99",
              "id.resp_p": 8443,
              "proto": "tcp",
              "duration": 12.0,
              "orig_bytes": 104857600,
              "resp_bytes": 4096,
              "orig_ip_bytes": 108000000,
              "resp_ip_bytes": 6400,
              "orig_pkts": 72000,
              "resp_pkts": 120,
              "conn_state": "SF",
              "history": "ShADadFf"
            }
            """;

        var entry = archive.Append(exfilJson, "zeek-01", "b1", "zeek", "7.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = new ZeekConnAdapter().Normalize(entry, "p1", "e1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        using var doc = JsonDocument.Parse(ev.ToJson());
        var accJson = doc.RootElement.GetProperty("network").GetProperty("accounting");
        Assert.Equal(104857600L, accJson.GetProperty("orig_l4_payload_bytes").GetInt64());
        Assert.Equal(4096L, accJson.GetProperty("resp_l4_payload_bytes").GetInt64());
        Assert.Equal(108000000L, accJson.GetProperty("orig_l3_bytes").GetInt64());
        Assert.Equal(6400L, accJson.GetProperty("resp_l3_bytes").GetInt64());
        Assert.Equal(72000L, accJson.GetProperty("orig_packets").GetInt64());
        Assert.Equal(120L, accJson.GetProperty("resp_packets").GetInt64());
        Assert.Equal(JsonValueKind.Null, accJson.GetProperty("orig_wire_bytes").ValueKind);
        Assert.Equal(JsonValueKind.Null, accJson.GetProperty("resp_wire_bytes").ValueKind);
    }

    [Fact]
    public void SuricataFlow_PopulatesDirectionalPacketsAndWireBytes_AndPreservesOneSidedFlows()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string biDirJson = """
            {
              "timestamp": "2026-11-29T10:10:02Z",
              "flow_id": 6001,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51432,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "app_proto": "tls",
              "flow": {
                "pkts_toserver": 14,
                "pkts_toclient": 12,
                "bytes_toserver": 1850,
                "bytes_toclient": 4920,
                "start": "2026-11-29T10:09:50Z",
                "end": "2026-11-29T10:10:00Z",
                "age": 10,
                "state": "closed"
              }
            }
            """;

        var biEntry = archive.Append(biDirJson, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var biEv = new SuricataEveFlowAdapter().Normalize(biEntry, "p1", "e1", 0, IngestUtc);
        ContractValidator.Validate(biEv);

        Assert.Equal(26L, biEv.Network.Accounting.Packets);
        Assert.Equal(6770L, biEv.Network.Accounting.WireBytes);
        Assert.Equal(14L, biEv.Network.Accounting.OrigPackets);
        Assert.Equal(12L, biEv.Network.Accounting.RespPackets);
        Assert.Equal(1850L, biEv.Network.Accounting.OrigWireBytes);
        Assert.Equal(4920L, biEv.Network.Accounting.RespWireBytes);
        Assert.Null(biEv.Network.Accounting.OrigL3Bytes);
        Assert.Null(biEv.Network.Accounting.RespL3Bytes);
        Assert.Null(biEv.Network.Accounting.OrigL4PayloadBytes);
        Assert.Null(biEv.Network.Accounting.RespL4PayloadBytes);
        Assert.Equal(MissingReason.not_observed, biEv.Quality.MissingReasons["orig_l3_bytes"]);
        Assert.Equal(MissingReason.not_observed, biEv.Quality.MissingReasons["resp_l4_payload_bytes"]);

        const string oneSidedJson = """
            {
              "timestamp": "2026-11-29T10:10:05Z",
              "flow_id": 6002,
              "event_type": "flow",
              "src_ip": "192.0.2.50",
              "src_port": 49153,
              "dest_ip": "198.51.100.20",
              "dest_port": 22,
              "proto": "TCP",
              "flow": {
                "pkts_toserver": 3,
                "bytes_toserver": 222,
                "start": "2026-11-29T10:10:04Z",
                "end": "2026-11-29T10:10:05Z",
                "age": 1,
                "state": "new"
              }
            }
            """;

        var oneEntry = archive.Append(oneSidedJson, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var oneEv = new SuricataEveFlowAdapter().Normalize(oneEntry, "p1", "e1", 0, IngestUtc);
        ContractValidator.Validate(oneEv);

        Assert.Null(oneEv.Network.Accounting.Packets);
        Assert.Null(oneEv.Network.Accounting.WireBytes);
        Assert.Equal(3L, oneEv.Network.Accounting.OrigPackets);
        Assert.Null(oneEv.Network.Accounting.RespPackets);
        Assert.Equal(222L, oneEv.Network.Accounting.OrigWireBytes);
        Assert.Null(oneEv.Network.Accounting.RespWireBytes);
    }

    [Fact]
    public void ZeekConn_DirectionalNet01Sanitization_NullifiesOnlyOffendingDirectionL4()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // OrigL3 (200) < OrigL4 (500) with missed_bytes > 0, while RespL3 (1500) >= RespL4 (1200) is valid.
        const string withMissed = """
            {
              "_log_type": "conn",
              "ts": 1795860620.0,
              "uid": "CzeekNet01Missed",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 51432,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 443,
              "proto": "tcp",
              "orig_bytes": 500,
              "resp_bytes": 1200,
              "orig_ip_bytes": 200,
              "resp_ip_bytes": 1500,
              "orig_pkts": 4,
              "resp_pkts": 6,
              "missed_bytes": 300,
              "conn_state": "SF",
              "history": "ShADadFf"
            }
            """;

        var entryMissed = archive.Append(withMissed, "zeek-01", "b1", "zeek", "7.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var evMissed = new ZeekConnAdapter().Normalize(entryMissed, "p1", "e1", 0, IngestUtc);
        ContractValidator.Validate(evMissed);

        Assert.Equal(200L, evMissed.Network.Accounting.OrigL3Bytes);
        Assert.Null(evMissed.Network.Accounting.OrigL4PayloadBytes);
        Assert.Equal(1200L, evMissed.Network.Accounting.RespL4PayloadBytes);
        Assert.Equal(MissingReason.inconsistent_source, evMissed.Quality.MissingReasons["orig_l4_payload_bytes"]);
        Assert.True(evMissed.Quality.CaptureDegraded);

        // Same directional anomaly with missed_bytes == 0 -> inconsistent_source_no_capture_loss.
        var noMissed = withMissed.Replace("\"CzeekNet01Missed\"", "\"CzeekNet01NoMissed\"").Replace("\"missed_bytes\": 300,", "\"missed_bytes\": 0,");
        var entryNoMissed = archive.Append(noMissed, "zeek-01", "b1", "zeek", "7.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var evNoMissed = new ZeekConnAdapter().Normalize(entryNoMissed, "p1", "e1", 0, IngestUtc);
        ContractValidator.Validate(evNoMissed);

        Assert.Null(evNoMissed.Network.Accounting.OrigL4PayloadBytes);
        Assert.Equal(1200L, evNoMissed.Network.Accounting.RespL4PayloadBytes);
        Assert.Equal(MissingReason.inconsistent_source_no_capture_loss, evNoMissed.Quality.MissingReasons["orig_l4_payload_bytes"]);
        Assert.False(evNoMissed.Quality.CaptureDegraded);
    }

    [Fact]
    public void ContractValidator_EnforcesDirectionalNonNegativityAndLayerInvariants()
    {
        var source = new SourceProvenance("zeek-01", "b1", "zeek", "7.0.0", "h", "span-a");
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, "rec-dir-1", EventType.flow_summary);
        var baseEv = new CanonicalEvent(
            SchemaName: ContractVersions.CanonicalSchemaName,
            SchemaVersion: ContractVersions.CanonicalSchemaVersion,
            EventType: EventType.flow_summary,
            EventId: eventId,
            Identity: new EventIdentity("p1", "e1", "rec-dir-1"),
            Source: source,
            Time: new EventTimestamps(ArchivedUtc, ArchivedUtc, IngestUtc),
            Correlation: new CorrelationMetadata("uid-1", "1:abc", 0, "span-a"),
            Network: new NetworkContext(
                "tcp", "192.0.2.10", 50000, "198.51.100.20", 443,
                Direction.initiator_to_responder, true,
                new NetworkAccounting(10, 1500, 1200, 1640, 4, 6, 500, 1000, 400, 800, 560, 1080)),
            Payload: new FlowSummaryPayload(FlowStage.final, 1.0, "SF", "ShADadFf", true, "tls", ArchivedUtc, ArchivedUtc),
            Quality: new ObservationQuality(false, false, 0, null, new Dictionary<string, MissingReason>()),
            RawRecordRef: "archive://0",
            RawRecordHash: "sha256:test"
        );

        ContractValidator.Validate(baseEv);

        // Negative directional counter must be rejected.
        var negOrigPkts = baseEv with { Network = baseEv.Network with { Accounting = baseEv.Network.Accounting with { OrigPackets = -1 } } };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(negOrigPkts));

        // OrigL3Bytes < OrigL4PayloadBytes must be rejected even if truncated.
        var badOrigL3 = baseEv with
        {
            Network = baseEv.Network with { Accounting = baseEv.Network.Accounting with { OrigL3Bytes = 300, OrigL4PayloadBytes = 400 } },
            Quality = baseEv.Quality with { Truncated = true }
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(badOrigL3));

        // Non-truncated OrigWireBytes < OrigL3Bytes must be rejected.
        var badOrigWire = baseEv with
        {
            Network = baseEv.Network with { Accounting = baseEv.Network.Accounting with { OrigWireBytes = 450, OrigL3Bytes = 500 } }
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(badOrigWire));

        // Truncated capture allows OrigWireBytes < OrigL3Bytes / OrigL4PayloadBytes.
        var truncatedOrigWire = badOrigWire with { Quality = baseEv.Quality with { Truncated = true } };
        ContractValidator.Validate(truncatedOrigWire);
    }
}
