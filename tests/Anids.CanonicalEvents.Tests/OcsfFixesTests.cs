using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class OcsfFixesTests
{
    [Fact]
    public void Ocsf_HasRequiredClassFields_AndKeepsDirectionInExtension()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(
            """{"native_flow_id":"f1","event_time":"2026-11-24T00:42:10.250Z","src_ip":"192.0.2.10","src_port":50001,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":5,"snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false}""",
            "sensor-01", "boot-1", "anids-flow-sensor", "0.1.0", "sha256:abc", "span-a");
        var ev = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), [new EarlyFlowSnapshotAdapter()])
            .ProcessArchiveEntry(entry).Event;

        var ocsf = OcsfMapper.ToOcsfRecord(ev);
        var conn = (Dictionary<string, object?>)ocsf["connection_info"]!;
        var ext = (Dictionary<string, object?>)ocsf["anids_extension"]!;

        Assert.Equal(4001, ocsf["class_uid"]);
        Assert.Equal(4, ocsf["category_uid"]);
        Assert.Equal(400106, ocsf["type_uid"]);
        Assert.True(conn.ContainsKey("community_uid"));
        Assert.False(conn.ContainsKey("direction"));
        Assert.Equal("initiator_to_responder", ext["direction"]);
    }
}