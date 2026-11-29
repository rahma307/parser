using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class SuricataEveFlowAdapterTests
{
    private static readonly DateTimeOffset ArchivedUtc = DateTimeOffset.Parse("2026-11-29T10:15:00Z");
    private static readonly DateTimeOffset IngestUtc = DateTimeOffset.Parse("2026-11-29T10:15:05Z");

    [Fact]
    public void SuricataFlowBytes_MapToWireBytes_AndMarkL3AndL4AsNotObserved()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "timestamp": "2026-11-29T10:10:02Z",
              "flow_id": 5001,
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

        var entry = archive.Append(json, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = new SuricataEveFlowAdapter().Normalize(entry, "norm-1", "ep-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        Assert.Equal(26L, ev.Network.Accounting.Packets);
        Assert.Equal(6770L, ev.Network.Accounting.WireBytes);
        Assert.Null(ev.Network.Accounting.L3Bytes);
        Assert.Null(ev.Network.Accounting.L4PayloadBytes);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["l3_bytes"]);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["l4_payload_bytes"]);
        Assert.DoesNotContain("wire_bytes", ev.Quality.MissingReasons.Keys);

        // ECS network.bytes represents L3 total and must NOT substitute WireBytes.
        var ecs = EcsMapper.ToEcsDocument(ev);
        var network = (Dictionary<string, object?>)ecs["network"]!;
        Assert.False(network.ContainsKey("bytes"));
    }

    [Fact]
    public void SuricataFlowMissingBytes_MarksWireBytesNotObserved()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "timestamp": "2026-11-29T10:10:02Z",
              "flow_id": 5002,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "dest_ip": "198.51.100.20",
              "proto": "TCP",
              "flow": { "state": "closed" }
            }
            """;

        var entry = archive.Append(json, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = new SuricataEveFlowAdapter().Normalize(entry, "norm-1", "ep-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        Assert.Null(ev.Network.Accounting.WireBytes);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["wire_bytes"]);
        Assert.Equal(MissingReason.not_observed, ev.Quality.MissingReasons["l3_bytes"]);
    }
}
