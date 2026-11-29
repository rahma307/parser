using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class InterchangeFixesTests
{
    private static Anids.CanonicalEvents.Contracts.CanonicalEvent Make(string json)
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(json, "sensor-01", "boot-1", "anids-flow-sensor", "0.1.0", "sha256:abc", "span-a");
        var pipeline = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), [new EarlyFlowSnapshotAdapter()]);
        return pipeline.ProcessArchiveEntry(entry).Event;
    }

    private const string Base =
        """{"native_flow_id":"f1","event_time":"2026-11-24T00:42:10.123456Z","src_ip":"192.0.2.10","src_port":50001,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false}""";

    [Fact]
    public void Ecs_NetworkBytesIsL3Total_AndDirectionMovedToExtension()
    {
        var ecs = EcsMapper.ToEcsDocument(Make(Base));
        var network = (Dictionary<string, object?>)ecs["network"]!;
        var anids = (Dictionary<string, object?>)ecs["anids"]!;

        Assert.Equal(1240L, network["bytes"]);
        Assert.False(network.ContainsKey("direction"));
        Assert.Equal("initiator_to_responder", anids["direction"]);
        Assert.Equal(810L, anids["l4_payload_bytes"]);
    }

    [Fact]
    public void Ecs_OmitsBytesWhenL3Unknown_InsteadOfSubstitutingL4()
    {
        var json = Base.Replace("\"l3_bytes_seen\":1240,", "");
        var network = (Dictionary<string, object?>)EcsMapper.ToEcsDocument(Make(json))["network"]!;
        Assert.False(network.ContainsKey("bytes"));
    }

    [Fact]
    public void Otel_KeepsSubMillisecondPrecision_AndSnakeCaseBody()
    {
        var otel = OpenTelemetryMapper.ToOtelLogRecord(Make(Base));

        Assert.Equal(123_456_000L, (long)otel["Timestamp"]! % 1_000_000_000L);

        var body = (JsonElement)otel["Body"]!;
        Assert.Equal("flow_snapshot", body.GetProperty("payload_kind").GetString());
        Assert.True(body.TryGetProperty("snapshot_sequence", out _));
        Assert.False(body.TryGetProperty("SnapshotSequence", out _));
    }
}