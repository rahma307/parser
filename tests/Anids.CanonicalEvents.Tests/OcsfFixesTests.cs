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
        var metadata = (Dictionary<string, object?>)ocsf["metadata"]!;
        var product = (Dictionary<string, object?>)metadata["product"]!;
        var conn = (Dictionary<string, object?>)ocsf["connection_info"]!;
        var unmapped = (Dictionary<string, object?>)ocsf["unmapped"]!;
        var ext = (Dictionary<string, object?>)unmapped["anids_extension"]!;

        Assert.Equal(4001, ocsf["class_uid"]);
        Assert.Equal(4, ocsf["category_uid"]);
        Assert.Equal(400106, ocsf["type_uid"]);
        Assert.Equal(1, ocsf["severity_id"]);
        Assert.Equal("1.3.0", metadata["version"]);
        Assert.Equal("anids-flow-sensor", product["vendor_name"]);
        Assert.Equal(0, conn["direction_id"]);
        Assert.False(conn.ContainsKey("community_uid"));
        Assert.False(conn.ContainsKey("direction"));
        Assert.False(ocsf.ContainsKey("anids_extension"));
        Assert.NotNull(ext["community_uid"]);
        Assert.Equal("initiator_to_responder", ext["direction"]);
    }

    [Fact]
    public void Ocsf_DetectionFinding_UsesUniqueFindingUid_AnalyticRuleId_AndEvidences()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(
            """{"event_type":"alert","timestamp":"2026-11-24T00:42:10Z","flow_id":100,"src_ip":"192.0.2.10","src_port":50001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2024001,"signature":"ET MALWARE Test","category":"A Network Trojan was detected","severity":1,"rev":3}}""",
            "s1", "b1", "suricata", "7.0", "sha256:abc", "span-a");
        var ev = new CanonicalNormalizationPipeline(archive, new IdempotentEventStore(), [new SuricataEveAlertAdapter()])
            .ProcessArchiveEntry(entry).Event;

        var ocsf = OcsfMapper.ToOcsfRecord(ev);
        var findingInfo = (Dictionary<string, object?>)ocsf["finding_info"]!;
        var analytic = (Dictionary<string, object?>)findingInfo["analytic"]!;
        var evidences = (Dictionary<string, object?>[])ocsf["evidences"]!;

        Assert.Equal(2004, ocsf["class_uid"]);
        Assert.Equal(4, ocsf["severity_id"]);
        Assert.Equal(ev.EventId, findingInfo["uid"]);
        Assert.Equal("2024001", analytic["uid"]);
        Assert.Equal("3", analytic["version"]);
        Assert.False(ocsf.ContainsKey("src_endpoint"));
        Assert.False(ocsf.ContainsKey("dst_endpoint"));
        Assert.Single(evidences);
        Assert.True(evidences[0].ContainsKey("src_endpoint"));
        Assert.True(evidences[0].ContainsKey("dst_endpoint"));
        Assert.True(evidences[0].ContainsKey("connection_info"));
    }

    [Fact]
    public void Ocsf_MapsDnsTlsAndSensorHealthPayloads()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(
            archive,
            new IdempotentEventStore(),
            [new DnsTransactionAdapter(), new TlsObservationAdapter(), new SensorHealthAdapter()]);

        var dnsEv = pipeline.ProcessArchiveEntry(archive.Append(
            """{"_log_type":"dns","ts":1795478401.25,"uid":"u1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"example.com","qtype_name":"A","rcode_name":"NOERROR","answers":["93.184.216.34"],"trans_id":7}""",
            "z1", "e1", "zeek", "6.0", "h", "p1")).Event;
        var tlsEv = pipeline.ProcessArchiveEntry(archive.Append(
            """{"event_type":"tls","timestamp":"2026-11-24T00:00:02Z","flow_id":100,"src_ip":"10.0.0.1","src_port":5555,"dest_ip":"1.1.1.1","dest_port":443,"proto":"tcp","tls":{"version":"TLS 1.3","sni":"example.com","ja4":"ja4val","alpn":["h2"]}}""",
            "s1", "e1", "suricata", "8.0", "h", "p1")).Event;
        var healthEv = pipeline.ProcessArchiveEntry(archive.Append(
            """{"event_type":"stats","timestamp":"2026-11-24T00:00:03Z","stats":{"capture":{"kernel_drops":5}}}""",
            "s1", "e1", "suricata", "8.0", "h", "p1")).Event;

        var ocsfDns = OcsfMapper.ToOcsfRecord(dnsEv);
        Assert.Equal(4003, ocsfDns["class_uid"]);
        Assert.Equal(400302, ocsfDns["type_uid"]);
        Assert.Equal(1, ocsfDns["severity_id"]);
        Assert.Equal("example.com", ((Dictionary<string, object?>)ocsfDns["query"]!)["hostname"]);
        Assert.Equal("NOERROR", ocsfDns["rcode"]);
        Assert.Single((Dictionary<string, object?>[])ocsfDns["answers"]!);

        var ocsfTls = OcsfMapper.ToOcsfRecord(tlsEv);
        Assert.Equal(1, ocsfTls["severity_id"]);
        var tlsObj = (Dictionary<string, object?>)ocsfTls["tls"]!;
        var tlsUnmapped = (Dictionary<string, object?>)((Dictionary<string, object?>)ocsfTls["unmapped"]!)["tls"]!;
        Assert.Equal("example.com", tlsObj["sni"]);
        Assert.Equal("TLS 1.3", tlsObj["version"]);
        Assert.False(tlsObj.ContainsKey("alpn"));
        Assert.False(tlsObj.ContainsKey("ja4"));
        Assert.False(tlsObj.ContainsKey("resumed"));
        Assert.Equal("h2", tlsUnmapped["alpn"]);
        Assert.Equal("ja4val", tlsUnmapped["ja4"]);

        var ocsfHealth = OcsfMapper.ToOcsfRecord(healthEv);
        Assert.Equal("degraded", ocsfHealth["status"]);
        Assert.Equal(3, ocsfHealth["severity_id"]);
        var healthUnmapped = (Dictionary<string, object?>)ocsfHealth["unmapped"]!;
        var healthExt = (Dictionary<string, object?>)((Dictionary<string, object?>)healthUnmapped["anids_extension"]!)["sensor_health"]!;
        Assert.Equal(5L, healthExt["capture_drops"]);
    }
}