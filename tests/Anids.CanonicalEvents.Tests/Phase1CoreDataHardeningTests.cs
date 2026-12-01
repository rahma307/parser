using System.Text;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Features;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class Phase1CoreDataHardeningTests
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
    // PIPE-02: Bounded sensor clock-skew tolerance vs severe corruption & lagging sensors
    // -------------------------------------------------------------------------

    [Fact]
    public void Pipe02_SensorAheadBy5ms_PassesWithoutQuarantine_While10sAheadQuarantines_AndLaggingSensorIsUntouched()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(
            archive, store, AllAdapters(), validateEvent: ContractValidator.Validate);

        var archivedUtc = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        var ingestUtc = archivedUtc.AddSeconds(1);

        // (a) PoC: Sensor clock is 5ms AHEAD of archive server (no observed_time field in raw JSON).
        // Must NOT be quarantined; ObservedTime adjusts cleanly while ArchivedTime remains exact.
        var ahead5msEntry = archive.Append(
            """{"timestamp":"2026-11-30T10:00:00.005Z","flow_id":501,"event_type":"alert","src_ip":"192.0.2.10","src_port":51000,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2001,"signature":"ET TEST","severity":2}}""",
            "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: archivedUtc);

        Assert.True(pipeline.TryProcessArchiveEntry(ahead5msEntry, out var ok5ms, ingestUtc));
        Assert.True(ok5ms.Inserted);
        Assert.Equal(archivedUtc, ok5ms.Event.Time.ArchivedTime);
        Assert.Equal(DateTimeOffset.Parse("2026-11-30T10:00:00.005Z"), ok5ms.Event.Time.ObservedTime);
        Assert.True(ok5ms.Event.Quality.ClockSkewAdjusted);
        Assert.Equal(5.0, ok5ms.Event.Quality.ClockSkewMilliseconds);

        // (b) Negative/Boundary: Sensor clock is 10 seconds AHEAD (> 5s tolerance) without observed_time -> MUST quarantine.
        var ahead10sEntry = archive.Append(
            """{"timestamp":"2026-11-30T10:00:10.000Z","flow_id":502,"event_type":"alert","src_ip":"192.0.2.10","src_port":51001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2002,"signature":"ET SKEW","severity":2}}""",
            "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: archivedUtc);

        Assert.False(pipeline.TryProcessArchiveEntry(ahead10sEntry, out _, ingestUtc));
        Assert.Single(pipeline.Quarantine);

        // (c) Negative/Legitimate: Sensor clock is LAGGING (event 10 minutes older than archived_time) -> untouched ObservedTime == ArchivedAtUtc.
        var laggingEntry = archive.Append(
            """{"timestamp":"2026-11-30T09:50:00.000Z","flow_id":503,"event_type":"alert","src_ip":"192.0.2.10","src_port":51002,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2003,"signature":"ET LAG","severity":2}}""",
            "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: archivedUtc);

        Assert.True(pipeline.TryProcessArchiveEntry(laggingEntry, out var okLag, ingestUtc));
        Assert.Equal(archivedUtc, okLag.Event.Time.ObservedTime);
        Assert.Equal(archivedUtc, okLag.Event.Time.ArchivedTime);
        Assert.False(okLag.Event.Quality.ClockSkewAdjusted);
        Assert.Null(okLag.Event.Quality.ClockSkewMilliseconds);

        // (d) Local NTP backward step (ArchivedAtUtc is 50ms ahead of live DateTimeOffset.UtcNow when ingestTimeUtc == null) -> clamped with ClockSkewAdjusted.
        var ntpAheadArchived = DateTimeOffset.UtcNow.AddMilliseconds(250);
        var ntpEntry = archive.Append(
            $$$"""{"timestamp":"{{{ntpAheadArchived.AddSeconds(-1):O}}}","flow_id":504,"event_type":"alert","src_ip":"192.0.2.10","src_port":51003,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"signature_id":2004,"signature":"ET NTP","severity":2}}""",
            "suri-01", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: ntpAheadArchived);
        Assert.True(pipeline.TryProcessArchiveEntry(ntpEntry, out var okNtp, ingestTimeUtc: null));
        Assert.True(okNtp.Event.Quality.ClockSkewAdjusted);
        Assert.True(okNtp.Event.Time.IngestTime >= okNtp.Event.Time.ArchivedTime!.Value);
    }

    // -------------------------------------------------------------------------
    // PIPE-03: Sub-millisecond / same-tick Alert & Endpoint Socket collisions vs Exact Retry
    // -------------------------------------------------------------------------

    [Fact]
    public void Pipe03_SameTickDistinctAlertsAndEndpointSockets_AreBothStored_WhileExactRetryDeduplicates()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(
            archive, store, AllAdapters(), validateEvent: ContractValidator.Validate);

        var archivedUtc = new DateTimeOffset(2026, 11, 30, 10, 5, 0, TimeSpan.Zero);
        var ingestUtc = archivedUtc.AddSeconds(1);

        // (a) Sub-millisecond microsecond alerts (same millisecond .123ms, different microseconds .123100Z vs .123400Z)
        // AND same-100ns-tick GRO burst packets distinguished by Suricata pcap_cnt (10001 vs 10002).
        const string alertMicro1 = """{"timestamp":"2026-11-30T10:00:00.123100Z","flow_id":9001,"event_type":"alert","src_ip":"192.0.2.10","src_port":52000,"dest_ip":"198.51.100.20","dest_port":80,"proto":"TCP","alert":{"signature_id":2100498,"signature":"ET GPL ATTACK_RESPONSE","severity":1,"rev":7}}""";
        const string alertMicro2 = """{"timestamp":"2026-11-30T10:00:00.123400Z","flow_id":9001,"event_type":"alert","src_ip":"192.0.2.10","src_port":52000,"dest_ip":"198.51.100.20","dest_port":80,"proto":"TCP","alert":{"signature_id":2100498,"signature":"ET GPL ATTACK_RESPONSE","severity":1,"rev":7}}""";
        const string alertSameTickPkt1 = """{"timestamp":"2026-11-30T10:00:00.123400Z","pcap_cnt":10001,"flow_id":9001,"event_type":"alert","src_ip":"192.0.2.10","src_port":52000,"dest_ip":"198.51.100.20","dest_port":80,"proto":"TCP","alert":{"signature_id":2100498,"signature":"ET GPL ATTACK_RESPONSE","severity":1,"rev":7}}""";
        const string alertSameTickPkt2 = """{"timestamp":"2026-11-30T10:00:00.123400Z","pcap_cnt":10002,"flow_id":9001,"event_type":"alert","src_ip":"192.0.2.10","src_port":52000,"dest_ip":"198.51.100.20","dest_port":80,"proto":"TCP","alert":{"signature_id":2100498,"signature":"ET GPL ATTACK_RESPONSE","severity":1,"rev":7}}""";

        var eAlert1 = archive.Append(alertMicro1, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var eAlert2 = archive.Append(alertMicro2, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var eAlertPkt1 = archive.Append(alertSameTickPkt1, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var eAlertPkt2 = archive.Append(alertSameTickPkt2, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var eAlert1Retry = archive.Append(alertMicro1, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        var r1 = pipeline.ProcessArchiveEntry(eAlert1, ingestUtc);
        var r2 = pipeline.ProcessArchiveEntry(eAlert2, ingestUtc);
        var rPkt1 = pipeline.ProcessArchiveEntry(eAlertPkt1, ingestUtc);
        var rPkt2 = pipeline.ProcessArchiveEntry(eAlertPkt2, ingestUtc);
        var r1Retry = pipeline.ProcessArchiveEntry(eAlert1Retry, ingestUtc);

        Assert.True(r1.Inserted);
        Assert.True(r2.Inserted);
        Assert.True(rPkt1.Inserted);
        Assert.True(rPkt2.Inserted);
        Assert.NotEqual(r1.Event.EventId, r2.Event.EventId);
        Assert.NotEqual(rPkt1.Event.EventId, rPkt2.Event.EventId);
        Assert.False(r1Retry.Inserted);
        Assert.Equal(1, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);

        // Two distinct Endpoint socket events for the same host_id and pid in the exact same timestamp.
        const string sock1 = """{"timestamp":"2026-11-30T10:00:00.500000Z","host_id":"wkstn-07","pid":4120,"process_name":"python.exe","src_ip":"192.0.2.50","src_port":55101,"dst_ip":"198.51.100.80","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""";
        const string sock2 = """{"timestamp":"2026-11-30T10:00:00.500000Z","host_id":"wkstn-07","pid":4120,"process_name":"python.exe","src_ip":"192.0.2.50","src_port":55102,"dst_ip":"198.51.100.80","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""";

        var eSock1 = archive.Append(sock1, "edr-01", "b1", "endpoint-agent", "2.0.0", "h", "edr", archiveTimestampUtc: archivedUtc);
        var eSock2 = archive.Append(sock2, "edr-01", "b1", "endpoint-agent", "2.0.0", "h", "edr", archiveTimestampUtc: archivedUtc);

        Assert.True(pipeline.ProcessArchiveEntry(eSock1, ingestUtc).Inserted);
        Assert.True(pipeline.ProcessArchiveEntry(eSock2, ingestUtc).Inserted);
        Assert.Equal(6, store.Count);
        Assert.Empty(pipeline.Quarantine);

        // (b) Explicit edge case (live capture omitting both pcap_cnt and tx_id with identical flow_id, sig_id, rev, and 100ns UtcTicks,
        // but conflicting payload): must NOT be silently dropped — second record raises EventConflictException into Quarantine.
        const string conflictNoCountersA = """{"timestamp":"2026-11-30T10:00:00.999999Z","flow_id":9009,"event_type":"alert","src_ip":"192.0.2.10","src_port":52000,"dest_ip":"198.51.100.20","dest_port":80,"proto":"TCP","payload_printable":"A","alert":{"signature_id":2100498,"signature":"ET GPL ATTACK_RESPONSE","severity":1,"rev":7}}""";
        const string conflictNoCountersB = """{"timestamp":"2026-11-30T10:00:00.999999Z","flow_id":9009,"event_type":"alert","src_ip":"192.0.2.10","src_port":52000,"dest_ip":"198.51.100.20","dest_port":80,"proto":"TCP","payload_printable":"B","alert":{"signature_id":2100498,"signature":"ET GPL ATTACK_RESPONSE","severity":1,"rev":7}}""";

        var eConfA = archive.Append(conflictNoCountersA, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var eConfB = archive.Append(conflictNoCountersB, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        Assert.True(pipeline.TryProcessArchiveEntry(eConfA, out _, ingestUtc));
        Assert.False(pipeline.TryProcessArchiveEntry(eConfB, out _, ingestUtc));
        Assert.Equal(1, store.ConflictsDetected);
        var conflictQuarantined = Assert.Single(pipeline.Quarantine);
        Assert.Equal(nameof(EventConflictException), conflictQuarantined.ErrorType);
        Assert.Equal(eConfB.RawRecordRef, conflictQuarantined.RawRecordRef);
    }

    // -------------------------------------------------------------------------
    // NEW-01: RFC 5952 IPv6 canonicalization, IPv4-mapped collapse, and invalid IP rejection
    // -------------------------------------------------------------------------

    [Fact]
    public void New01_Ipv6VariantsAndIpv4MappedAddresses_CanonicalizeToSameHost_AndInvalidIpsAreRejected()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(
            archive, store, AllAdapters(), validateEvent: ContractValidator.Validate);
        var engine = new StatefulFeatureEngine();

        var archivedUtc = new DateTimeOffset(2026, 11, 30, 10, 10, 0, TimeSpan.Zero);
        var ingestUtc = archivedUtc.AddSeconds(1);

        // Expanded uppercase IPv6 vs compressed RFC 5952 IPv6 -> must normalize to "2001:db8::1" and share 1 entity window!
        var ipv6Expanded = archive.Append(
            """{"_log_type":"conn","ts":1796023200.0,"uid":"C6A","id.orig_h":"2001:0DB8:0000:0000:0000:0000:0000:0001","id.orig_p":50001,"id.resp_h":"2001:0DB8:0000:0000:0000:0000:0000:0002","id.resp_p":443,"proto":"tcp","orig_bytes":100,"resp_bytes":200,"orig_ip_bytes":140,"resp_ip_bytes":240,"orig_pkts":2,"resp_pkts":2,"conn_state":"SF"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var ipv6Compressed = archive.Append(
            """{"_log_type":"conn","ts":1796023201.0,"uid":"C6B","id.orig_h":"2001:db8::1","id.orig_p":50002,"id.resp_h":"2001:db8::2","id.resp_p":443,"proto":"tcp","orig_bytes":150,"resp_bytes":250,"orig_ip_bytes":190,"resp_ip_bytes":290,"orig_pkts":2,"resp_pkts":2,"conn_state":"SF"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        var ev6A = pipeline.ProcessArchiveEntry(ipv6Expanded, ingestUtc).Event;
        var ev6B = pipeline.ProcessArchiveEntry(ipv6Compressed, ingestUtc).Event;

        Assert.Equal("2001:db8::1", ev6A.Network.SrcIp);
        Assert.Equal("2001:db8::2", ev6A.Network.DstIp);
        engine.UpdateAndExtract(ev6A);
        engine.UpdateAndExtract(ev6B);
        Assert.Equal(1, engine.ActiveEntityCount);

        // Link-local zone ID (%eth0) and IPv4-mapped IPv6 (::ffff:192.0.2.10) normalize cleanly.
        var mappedAndZone = archive.Append(
            """{"timestamp":"2026-11-30T10:00:02Z","host_id":"h1","pid":100,"process_name":"app","src_ip":"FE80:0000:0000:0000:0000:0000:0000:0001%eth0","src_port":55000,"dst_ip":"::FFFF:192.0.2.10","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}""",
            "edr-01", "b1", "endpoint-agent", "2.0", "h", "edr", archiveTimestampUtc: archivedUtc);
        var evMapped = pipeline.ProcessArchiveEntry(mappedAndZone, ingestUtc).Event;
        Assert.Equal("fe80::1", evMapped.Network.SrcIp);
        Assert.Equal("192.0.2.10", evMapped.Network.DstIp);

        // Invalid IP strings ("not-an-ip", integer-only "12345") must be rejected!
        var invalidIp1 = archive.Append(
            """{"_log_type":"conn","ts":1796023202.0,"uid":"CBadIp1","id.orig_h":"not-an-ip","id.orig_p":50001,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","conn_state":"SF"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var invalidIp2 = archive.Append(
            """{"_log_type":"conn","ts":1796023203.0,"uid":"CBadIp2","id.orig_h":"12345","id.orig_p":50001,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","conn_state":"SF"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        Assert.False(pipeline.TryProcessArchiveEntry(invalidIp1, out _, ingestUtc));
        Assert.False(pipeline.TryProcessArchiveEntry(invalidIp2, out _, ingestUtc));
        Assert.Equal(2, pipeline.Quarantine.Count);

        // ContractValidator directly rejects non-canonical IPv6 or octal IPv4 even if constructed manually.
        Assert.Throws<ContractValidationException>(() =>
            ContractValidator.Validate(ev6A with { Network = ev6A.Network with { SrcIp = "2001:0DB8::1" } }));
        Assert.Throws<ContractValidationException>(() =>
            ContractValidator.Validate(ev6A with { Network = ev6A.Network with { SrcIp = "010.0.0.1" } }));
    }

    // -------------------------------------------------------------------------
    // NEW-02: Duplicate JSON keys (including Unicode \uXXXX escapes) & excessive depth
    // -------------------------------------------------------------------------

    [Fact]
    public void New02_DuplicateJsonKeysIncludingUnicodeEscapes_AndExcessiveDepth_AreArchivedRawThenQuarantined()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(
            archive, store, AllAdapters(), validateEvent: ContractValidator.Validate);

        var archivedUtc = new DateTimeOffset(2026, 11, 30, 10, 0, 5, TimeSpan.Zero);
        var ingestUtc = archivedUtc.AddSeconds(1);

        // 1. Direct duplicate key smuggling ("event_type":"stats" then "event_type":"alert").
        var dupDirect = archive.Append(
            """{"timestamp":"2026-11-30T10:00:00Z","event_type":"stats","packets_dropped":0,"event_type":"alert"}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        // 2. Unicode-escaped duplicate key smuggling ("packets_dropped" vs "p\u0061ckets_dropped").
        var dupUnicode = archive.Append(
            """{"timestamp":"2026-11-30T10:00:01Z","event_type":"stats","packets_dropped":0,"p\u0061ckets_dropped":999}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        // 3. Deeply nested JSON (> 32 levels).
        var sb = new StringBuilder();
        sb.Append("""{"timestamp":"2026-11-30T10:00:02Z","event_type":"stats","packets_dropped":0,"deep":""");
        for (var i = 0; i < 40; i++) sb.Append("""{"a":""");
        sb.Append('1');
        for (var i = 0; i < 40; i++) sb.Append('}');
        sb.Append('}');
        var tooDeep = archive.Append(sb.ToString(), "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        // 4. Legitimate control: same key name in DIFFERENT nested objects must still succeed!
        var validNestedSameKey = archive.Append(
            """{"timestamp":"2026-11-30T10:00:03Z","flow_id":88,"event_type":"dns","src_ip":"192.0.2.10","src_port":53000,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{"type":"answer","id":7,"rrname":"ok.example","rrtype":"A","answers":[{"rrname":"ok.example","rrtype":"A","ttl":60,"rdata":"203.0.113.5"}]}}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        // Layer 1 preserved all 4 raw records.
        Assert.True(dupDirect.VerifyIntegrity());
        Assert.True(dupUnicode.VerifyIntegrity());
        Assert.True(tooDeep.VerifyIntegrity());

        // Layer 2 rejects all 3 smuggled/deep payloads and accepts the valid nested record.
        Assert.False(pipeline.TryProcessArchiveEntry(dupDirect, out _, ingestUtc));
        Assert.False(pipeline.TryProcessArchiveEntry(dupUnicode, out _, ingestUtc));
        Assert.False(pipeline.TryProcessArchiveEntry(tooDeep, out _, ingestUtc));
        Assert.True(pipeline.TryProcessArchiveEntry(validNestedSameKey, out var okNested, ingestUtc));
        Assert.True(okNested.Inserted);
        Assert.Equal(3, pipeline.Quarantine.Count);
        Assert.Equal(nameof(DuplicateJsonPropertyException), pipeline.Quarantine[0].ErrorType);
        Assert.Equal(nameof(DuplicateJsonPropertyException), pipeline.Quarantine[1].ErrorType);
        Assert.Contains("Json", pipeline.Quarantine[2].ErrorType, StringComparison.Ordinal);
    }

    // -------------------------------------------------------------------------
    // NET-02: Zeek untagged mutual exclusion & direct Normalize vs Pipeline parity
    // -------------------------------------------------------------------------

    [Fact]
    public void Net02_UntaggedZeekMutualExclusion_AndDirectNormalizeMatchesPipelineDefaults()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var archivedUtc = new DateTimeOffset(2026, 11, 30, 10, 15, 0, TimeSpan.Zero);
        var ingestUtc = archivedUtc.AddSeconds(5);

        // 1. Untagged Zeek SSL record without server_name/ssl_history (only cipher + established) must match ONLY TlsObservationAdapter,
        // and hybrid record mixing conn_state + cipher must NOT silently match ZeekConnAdapter.
        var untaggedCipherOnly = archive.Append(
            """{"ts":1796023200.0,"uid":"CSSL1","id.orig_h":"192.0.2.10","id.orig_p":50000,"id.resp_h":"198.51.100.20","id.resp_p":443,"cipher":"TLS_AES_128_GCM_SHA256","established":true}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);
        var hybridAmbiguous = archive.Append(
            """{"ts":1796023201.0,"uid":"CHybrid","id.orig_h":"192.0.2.10","id.orig_p":50001,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","conn_state":"SF","cipher":"TLS_AES_128_GCM_SHA256"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        var matchingCipherOnly = AllAdapters().Where(a => a.CanHandle(untaggedCipherOnly)).ToList();
        Assert.Single(matchingCipherOnly);
        Assert.IsType<TlsObservationAdapter>(matchingCipherOnly[0]);

        Assert.False(new ZeekConnAdapter().CanHandle(hybridAmbiguous));

        // 2. Direct adapter.Normalize must apply MissingReasonNormalizer (e.g. Suricata TLS source_omitted & inconsistent wire_bytes).
        var suriTlsEntry = archive.Append(
            """{"timestamp":"2026-11-30T10:14:00Z","flow_id":77,"event_type":"tls","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"example.org","alpn":"h2"}}""",
            "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        var directTls = new TlsObservationAdapter().Normalize(suriTlsEntry, "norm-1", "ep-1", 0, ingestUtc);
        Assert.Equal(MissingReason.source_omitted, directTls.Quality.MissingReasons["cipher_suite"]);
        Assert.Equal(MissingReason.source_omitted, directTls.Quality.MissingReasons["resumed"]);

        var badWireSnapEntry = archive.Append(
            """{"native_flow_id":"f-direct-wire","event_time":"2026-11-30T10:14:10Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"wire_bytes_seen":500,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-30T10:14:09Z","last_seen_time":"2026-11-30T10:14:10Z","is_final":false,"app_protocol":"tls"}""",
            "sensor-01", "b1", "anids-flow-sensor", "0.1.0", "h", "span-a", archiveTimestampUtc: archivedUtc);

        var directSnap = new EarlyFlowSnapshotAdapter().Normalize(badWireSnapEntry, "norm-1", "ep-1", 0, ingestUtc);
        Assert.Null(directSnap.Network.Accounting.WireBytes);
        Assert.Equal(MissingReason.inconsistent_source, directSnap.Quality.MissingReasons["wire_bytes"]);
        ContractValidator.Validate(directSnap);
    }
}
