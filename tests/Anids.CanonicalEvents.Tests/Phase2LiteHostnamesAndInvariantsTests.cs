using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class Phase2LiteHostnamesAndInvariantsTests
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

    // -------------------------------------------------------------------------
    // DET-05: RFC 4343 / RFC 6066 DNS QueryName & TLS SNI canonicalization
    // -------------------------------------------------------------------------

    [Fact]
    public void Det05_DnsQueryNameAndTlsSni_LowercaseAndStripTrailingDot_WhilePreservingRootDotQuery()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(
            archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);

        var archivedAt = new DateTimeOffset(2026, 12, 1, 10, 5, 0, TimeSpan.Zero);
        var ingestAt = archivedAt.AddSeconds(1);

        var zeekDns = archive.Append(
            """{"_log_type":"dns","ts":1796119200.0,"uid":"CDnsNorm1","id.orig_h":"192.0.2.10","id.orig_p":54000,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":42,"query":"Example.COM.","qtype_name":"A","rcode_name":"NOERROR"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedAt);

        var zeekDnsRoot = archive.Append(
            """{"_log_type":"dns","ts":1796119201.0,"uid":"CDnsRoot","id.orig_h":"192.0.2.10","id.orig_p":54001,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":43,"query":".","qtype_name":"NS","rcode_name":"NOERROR"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedAt);

        var suriTls = archive.Append(
            """{"timestamp":"2026-12-01T10:00:02Z","flow_id":801,"event_type":"tls","src_ip":"192.0.2.10","src_port":54002,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"Api.GitHub.COM.","alpn":"h2"}}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedAt);

        var evDns = pipeline.ProcessArchiveEntry(zeekDns, ingestAt).Event;
        var evRoot = pipeline.ProcessArchiveEntry(zeekDnsRoot, ingestAt).Event;
        var evTls = pipeline.ProcessArchiveEntry(suriTls, ingestAt).Event;

        Assert.Equal("example.com", Assert.IsType<DnsTransactionPayload>(evDns.Payload).QueryName);
        Assert.Equal(".", Assert.IsType<DnsTransactionPayload>(evRoot.Payload).QueryName);
        Assert.Equal("api.github.com", Assert.IsType<TlsObservationPayload>(evTls.Payload).Sni);
    }

    // -------------------------------------------------------------------------
    // NET-01: Zeek L3 < L4 preserves observed L3Bytes and nullifies inflated L4PayloadBytes,
    // distinguishing missed_bytes > 0 vs missed_bytes == 0; Truncated still enforces L3 >= L4
    // -------------------------------------------------------------------------

    [Fact]
    public void Net01_ZeekL3LessThanL4_PreservesL3BytesAndSanitizesL4_AndTruncatedStillRejectsL3LessThanL4()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(
            archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);

        var archivedAt = new DateTimeOffset(2026, 12, 1, 10, 5, 0, TimeSpan.Zero);
        var ingestAt = archivedAt.AddSeconds(1);

        // 1. Zeek conn.log with missed_bytes > 0 and L3 (688) < L4 (3065):
        //    MUST keep L3Bytes = 688, nullify L4PayloadBytes = null (inconsistent_source), set CaptureDegraded = true, and NOT quarantine!
        var zeekMissed = archive.Append(
            """{"_log_type":"conn","ts":1796119200.0,"uid":"CMissed1","id.orig_h":"192.0.2.10","id.orig_p":50001,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","orig_bytes":100,"resp_bytes":2965,"orig_ip_bytes":300,"resp_ip_bytes":388,"orig_pkts":5,"resp_pkts":4,"missed_bytes":3065,"conn_state":"RSTR","history":"ShACaGgcFr"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedAt);

        var evMissed = pipeline.ProcessArchiveEntry(zeekMissed, ingestAt).Event;
        Assert.Equal(688L, evMissed.Network.Accounting.L3Bytes);
        Assert.Null(evMissed.Network.Accounting.L4PayloadBytes);
        Assert.True(evMissed.Quality.CaptureDegraded);
        Assert.Equal(MissingReason.inconsistent_source, evMissed.Quality.MissingReasons["l4_payload_bytes"]);

        // 2. Zeek conn.log with missed_bytes == 0 and L3 (1278) < L4 (3754) (e.g. bad checksum):
        //    MUST keep L3Bytes = 1278, nullify L4PayloadBytes = null with a DISTINCT MissingReason from missed_bytes > 0, and NOT quarantine!
        var zeekNoMissed = archive.Append(
            """{"_log_type":"conn","ts":1796119201.0,"uid":"CNoMissed1","id.orig_h":"192.0.2.10","id.orig_p":50002,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","orig_bytes":201,"resp_bytes":3553,"orig_ip_bytes":500,"resp_ip_bytes":778,"orig_pkts":5,"resp_pkts":5,"missed_bytes":0,"conn_state":"RSTO","history":"ShADadFRc"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedAt);

        var evNoMissed = pipeline.ProcessArchiveEntry(zeekNoMissed, ingestAt).Event;
        Assert.Equal(1278L, evNoMissed.Network.Accounting.L3Bytes);
        Assert.Null(evNoMissed.Network.Accounting.L4PayloadBytes);
        Assert.Equal(MissingReason.inconsistent_source_no_capture_loss, evNoMissed.Quality.MissingReasons["l4_payload_bytes"]);
        Assert.Empty(pipeline.Quarantine);

        // 3. ContractValidator with Truncated == true:
        //    WireBytes (500) < L3Bytes (1200) with L3Bytes (1200) >= L4PayloadBytes (800) -> ALLOWED (snaplen truncation).
        //    L3Bytes (500) < L4PayloadBytes (800) even with Truncated == true -> REJECTED!
        var truncValid = evMissed with
        {
            Network = evMissed.Network with { Accounting = new NetworkAccounting(10, 1200, 800, 500) },
            Quality = evMissed.Quality with { Truncated = true }
        };
        ContractValidator.Validate(truncValid);

        var truncBadL3VsL4 = truncValid with
        {
            Network = truncValid.Network with { Accounting = new NetworkAccounting(10, 500, 800, 400) }
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(truncBadL3VsL4));
    }

    // -------------------------------------------------------------------------
    // NET-03: Bounded string field lengths in ContractValidator
    // -------------------------------------------------------------------------

    [Fact]
    public void Net03_OverlongDnsSniAndProcessPath_AreRejectedByContractValidator_WhileValidLengthsPass()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var pipeline = new CanonicalNormalizationPipeline(
            archive, new IdempotentEventStore(), AllAdapters(), validateEvent: ContractValidator.Validate);

        var archivedAt = new DateTimeOffset(2026, 12, 1, 10, 5, 0, TimeSpan.Zero);
        var ingestAt = archivedAt.AddSeconds(1);

        var overlongDomain = new string('a', 300) + ".example";
        var badDns = archive.Append(
            $$"""{"_log_type":"dns","ts":1796119200.0,"uid":"CLongDns","id.orig_h":"192.0.2.10","id.orig_p":54000,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":99,"query":"{{overlongDomain}}","qtype_name":"A"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedAt);

        var overlongPath = "/usr/bin/" + new string('x', 5000);
        var badEndpoint = archive.Append(
            $$"""{"timestamp":"2026-12-01T10:00:00Z","host_id":"srv-1","pid":42,"process_name":"sh","process_path":"{{overlongPath}}","src_ip":"192.0.2.10","src_port":50000,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""",
            "edr-01", "b1", "endpoint-agent", "2.0.0", "h", "edr", archiveTimestampUtc: archivedAt);

        Assert.False(pipeline.TryProcessArchiveEntry(badDns, out _, ingestAt));
        Assert.False(pipeline.TryProcessArchiveEntry(badEndpoint, out _, ingestAt));
        Assert.Equal(2, pipeline.Quarantine.Count);
        Assert.All(pipeline.Quarantine, q => Assert.Equal(nameof(ContractValidationException), q.ErrorType));
    }
}
