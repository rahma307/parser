using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class Phase5OcsfVendorNameTests
{
    [Theory]
    [InlineData("zeek", "Zeek")]
    [InlineData("ZEEK", "Zeek")]
    [InlineData("Zeek", "Zeek")]
    [InlineData("suricata", "OISF")]
    [InlineData("SURICATA", "OISF")]
    [InlineData("Suricata", "OISF")]
    [InlineData("anids-flow-sensor", "anids-flow-sensor")]
    [InlineData("custom-sensor", "custom-sensor")]
    [InlineData("", "A-NIDS")]
    [InlineData("   ", "A-NIDS")]
    [InlineData(null, "A-NIDS")]
    public void OcsfMapper_ResolvesCanonicalVendorName(string? sensorProduct, string expectedVendorName)
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(
            """{"native_flow_id":"f1","event_time":"2026-11-24T00:42:10.250Z","src_ip":"192.0.2.10","src_port":50001,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":5,"snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false}""",
            "sensor-01", "boot-1", "anids-flow-sensor", "0.1.0", "sha256:abc", "span-a");
        var baseEvent = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), [new EarlyFlowSnapshotAdapter()])
            .ProcessArchiveEntry(entry).Event;

        var ev = baseEvent with
        {
            Source = baseEvent.Source with { SensorProduct = sensorProduct! }
        };

        var ocsf = OcsfMapper.ToOcsfRecord(ev);
        var metadata = (Dictionary<string, object?>)ocsf["metadata"]!;
        var product = (Dictionary<string, object?>)metadata["product"]!;

        Assert.Equal(expectedVendorName, product["vendor_name"]);
    }
}
