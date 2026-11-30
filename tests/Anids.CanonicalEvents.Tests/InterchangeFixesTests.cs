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
    public void Ecs_MapsAlertRule_IntrusionDetectionCategory_DnsAndTlsPayloads()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(
            archive,
            new IdempotentEventStore(),
            [new SuricataEveAlertAdapter(), new DnsTransactionAdapter(), new TlsObservationAdapter()]);

        var alertEv = pipeline.ProcessArchiveEntry(archive.Append(
            """{"event_type":"alert","timestamp":"2026-11-24T00:42:10Z","flow_id":100,"src_ip":"192.0.2.10","src_port":50001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"signature_id":2024001,"signature":"ET MALWARE Test","category":"Trojan","severity":1,"rev":2}}""",
            "s1", "b1", "suricata", "7.0", "sha256:abc", "span-a")).Event;
        var dnsEv = pipeline.ProcessArchiveEntry(archive.Append(
            """{"_log_type":"dns","ts":1795478401.25,"uid":"u1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"example.com","qtype_name":"A","rcode_name":"NOERROR","answers":["93.184.216.34"],"trans_id":7}""",
            "z1", "e1", "zeek", "6.0", "h", "p1")).Event;
        var tlsEv = pipeline.ProcessArchiveEntry(archive.Append(
            """{"event_type":"tls","timestamp":"2026-11-24T00:00:02Z","flow_id":100,"src_ip":"10.0.0.1","src_port":5555,"dest_ip":"1.1.1.1","dest_port":443,"proto":"tcp","tls":{"version":"TLS 1.3","sni":"example.com","ja4":"ja4val","alpn":["h2"]}}""",
            "s1", "e1", "suricata", "8.0", "h", "p1")).Event;

        var ecsAlert = EcsMapper.ToEcsDocument(alertEv);
        var eventObj = (Dictionary<string, object?>)ecsAlert["event"]!;
        var observerObj = (Dictionary<string, object?>)ecsAlert["observer"]!;
        var ruleObj = (Dictionary<string, object?>)ecsAlert["rule"]!;
        var anidsObj = (Dictionary<string, object?>)ecsAlert["anids"]!;
        Assert.Equal(["intrusion_detection"], (string[])eventObj["category"]!);
        Assert.Equal("2024001", ruleObj["id"]);
        Assert.Equal("ET MALWARE Test", ruleObj["name"]);
        Assert.Equal("Trojan", ruleObj["category"]);
        Assert.Equal("2", ruleObj["version"]);
        Assert.False(observerObj.ContainsKey("ingress"));
        Assert.Equal("span-a", anidsObj["observation_point"]);

        var ecsDns = EcsMapper.ToEcsDocument(dnsEv);
        var dnsObj = (Dictionary<string, object?>)ecsDns["dns"]!;
        Assert.Equal("example.com", ((Dictionary<string, object?>)dnsObj["question"]!)["name"]);
        Assert.Equal("NOERROR", dnsObj["response_code"]);
        Assert.Single((Dictionary<string, object?>[])dnsObj["answers"]!);
        Assert.Equal("dns", ((Dictionary<string, object?>)ecsDns["network"]!)["protocol"]);

        var ecsTls = EcsMapper.ToEcsDocument(tlsEv);
        var tlsObj = (Dictionary<string, object?>)ecsTls["tls"]!;
        var tlsClientObj = (Dictionary<string, object?>)tlsObj["client"]!;
        var tlsAnidsObj = (Dictionary<string, object?>)ecsTls["anids"]!;
        Assert.Equal("TLS 1.3", tlsObj["version"]);
        Assert.Equal("example.com", tlsClientObj["server_name"]);
        Assert.False(tlsClientObj.ContainsKey("ja4"));
        Assert.Equal("ja4val", tlsAnidsObj["tls_ja4"]);
        Assert.Equal("tls", ((Dictionary<string, object?>)ecsTls["network"]!)["protocol"]);
    }

    [Fact]
    public void Otel_KeepsSubMillisecondPrecision_AndSnakeCaseBody()
    {
        var otel = OpenTelemetryMapper.ToOtelLogRecord(Make(Base));
        var attrs = (Dictionary<string, object?>)otel["Attributes"]!;

        Assert.Equal(123_456_000L, (long)otel["Timestamp"]! % 1_000_000_000L);
        Assert.Equal(Anids.CanonicalEvents.Contracts.ContractVersions.OpenTelemetryLogVersion, otel["SchemaVersion"]);
        Assert.Equal(9, otel["SeverityNumber"]);
        Assert.Equal("INFO", otel["SeverityText"]);
        Assert.Equal("tcp", attrs["network.transport"]);
        Assert.False(attrs.ContainsKey("network.protocol.name"));

        var body = (JsonElement)otel["Body"]!;
        Assert.Equal("flow_snapshot", body.GetProperty("payload_kind").GetString());
        Assert.True(body.TryGetProperty("snapshot_sequence", out _));
        Assert.False(body.TryGetProperty("SnapshotSequence", out _));
    }

    [Fact]
    public void Otel_MapsAppProtocolToNetworkProtocolName_AndSeverityNumberForAlerts()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(
            archive,
            new IdempotentEventStore(),
            [new SuricataEveAlertAdapter(), new DnsTransactionAdapter()]);

        var highAlert = pipeline.ProcessArchiveEntry(archive.Append(
            """{"event_type":"alert","timestamp":"2026-11-24T00:42:10Z","flow_id":100,"src_ip":"192.0.2.10","src_port":50001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"signature_id":2024001,"signature":"High Alert","category":"Trojan","severity":1}}""",
            "s1", "b1", "suricata", "7.0", "sha256:abc", "span-a")).Event;
        var dnsEv = pipeline.ProcessArchiveEntry(archive.Append(
            """{"_log_type":"dns","ts":1795478401.25,"uid":"u1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"example.com","qtype_name":"A","rcode_name":"NOERROR","trans_id":7}""",
            "z1", "e1", "zeek", "6.0", "h", "p1")).Event;

        var otelAlert = OpenTelemetryMapper.ToOtelLogRecord(highAlert);
        var alertAttrs = (Dictionary<string, object?>)otelAlert["Attributes"]!;
        Assert.Equal(17, otelAlert["SeverityNumber"]);
        Assert.Equal("ERROR", otelAlert["SeverityText"]);
        Assert.Equal("tcp", alertAttrs["network.transport"]);
        Assert.Equal("tls", alertAttrs["network.protocol.name"]);

        var otelDns = OpenTelemetryMapper.ToOtelLogRecord(dnsEv);
        var dnsAttrs = (Dictionary<string, object?>)otelDns["Attributes"]!;
        Assert.Equal(9, otelDns["SeverityNumber"]);
        Assert.Equal("udp", dnsAttrs["network.transport"]);
        Assert.Equal("dns", dnsAttrs["network.protocol.name"]);
    }
}