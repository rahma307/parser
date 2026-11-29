using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class DnsTransactionAdapterTests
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

    private static DnsTransactionAdapter Adapter() => new();

    private static JsonElement GetSerializedPayload(CanonicalEvent ev)
    {
        using var doc = JsonDocument.Parse(ev.ToJson());
        return doc.RootElement.GetProperty("payload").Clone();
    }

    private static void AssertAnswerDetail(
        JsonElement item,
        string? expectedName,
        string? expectedType,
        long? expectedTtl,
        string expectedData)
    {
        Assert.Equal(expectedName, item.GetProperty("record_name").GetString());
        Assert.Equal(expectedType, item.GetProperty("record_type").GetString());
        if (expectedTtl.HasValue)
            Assert.Equal(expectedTtl.Value, item.GetProperty("ttl").GetInt64());
        else
            Assert.Equal(JsonValueKind.Null, item.GetProperty("ttl").ValueKind);

        Assert.Equal(expectedData, item.GetProperty("data").GetString());
    }

    private const string SuricataV2QueryJson = """
        {
          "timestamp": "2026-11-24T00:42:10.100000+0000",
          "flow_id": 184920348192,
          "in_iface": "eth0",
          "event_type": "dns",
          "src_ip": "192.0.2.10",
          "src_port": 54321,
          "dest_ip": "198.51.100.53",
          "dest_port": 53,
          "proto": "UDP",
          "dns": {
            "version": 2,
            "type": "query",
            "id": 48210,
            "tx_id": 0,
            "rrname": "www.suricata.io",
            "rrtype": "A",
            "opcode": 0,
            "rd": true
          }
        }
        """;

    private const string SuricataV2AnswerJson = """
        {
          "timestamp": "2026-11-24T00:42:10.201110+0000",
          "flow_id": 184920348192,
          "in_iface": "eth0",
          "event_type": "dns",
          "src_ip": "198.51.100.53",
          "src_port": 53,
          "dest_ip": "192.0.2.10",
          "dest_port": 54321,
          "proto": "UDP",
          "dns": {
            "version": 2,
            "type": "answer",
            "id": 48210,
            "tx_id": 0,
            "flags": "8180",
            "qr": true,
            "rd": true,
            "ra": true,
            "opcode": 0,
            "rrname": "www.suricata.io",
            "rrtype": "A",
            "rcode": "NOERROR",
            "answers": [
              {
                "rrname": "www.suricata.io",
                "rrtype": "CNAME",
                "ttl": 3597,
                "rdata": "suricata.io"
              },
              {
                "rrname": "suricata.io",
                "rrtype": "A",
                "ttl": 300,
                "rdata": "192.0.2.42"
              }
            ]
          }
        }
        """;

    private const string SuricataV1RdataAnswerJson = """
        {
          "timestamp": "2026-11-24T00:42:11.050000Z",
          "flow_id": 184920348199,
          "event_type": "dns",
          "src_ip": "198.51.100.53",
          "src_port": 53,
          "dest_ip": "192.0.2.10",
          "dest_port": 55100,
          "proto": "UDP",
          "dns": {
            "type": "answer",
            "id": 9911,
            "rrname": "legacy.example.org",
            "rrtype": "A",
            "rcode": "NOERROR",
            "ttl": 600,
            "rdata": "198.51.100.20"
          }
        }
        """;

    private const string SuricataV3RequestJson = """
        {
          "timestamp": "2026-11-24T00:42:12.000100+0000",
          "flow_id": 7788990011,
          "event_type": "dns",
          "src_ip": "192.0.2.25",
          "src_port": 51111,
          "dest_ip": "198.51.100.53",
          "dest_port": 53,
          "proto": "UDP",
          "dns": {
            "version": 3,
            "type": "request",
            "id": 16000,
            "tx_id": 2,
            "queries": [
              {
                "rrname": "v3.example.org",
                "rrtype": "AAAA"
              }
            ]
          }
        }
        """;

    private const string SuricataV3ResponseJson = """
        {
          "timestamp": "2026-11-24T00:42:12.025000+0000",
          "flow_id": 7788990011,
          "event_type": "dns",
          "src_ip": "198.51.100.53",
          "src_port": 53,
          "dest_ip": "192.0.2.25",
          "dest_port": 51111,
          "proto": "UDP",
          "dns": {
            "version": 3,
            "type": "response",
            "id": 16000,
            "tx_id": 2,
            "rcode": "NOERROR",
            "queries": [
              {
                "rrname": "v3.example.org",
                "rrtype": "AAAA"
              }
            ],
            "answers": [
              {
                "rrname": "v3.example.org",
                "rrtype": "AAAA",
                "ttl": 120,
                "rdata": "2001:db8::10"
              }
            ]
          }
        }
        """;

    private const string ZeekTaggedDnsJson = """
        {
          "_log_type": "dns",
          "ts": 1795478401.250,
          "uid": "C8x9k2Dns01",
          "id.orig_h": "192.0.2.10",
          "id.orig_p": 54000,
          "id.resp_h": "198.51.100.53",
          "id.resp_p": 53,
          "proto": "udp",
          "trans_id": 4211,
          "query": "example.org",
          "qtype_name": "A",
          "rcode_name": "NOERROR",
          "answers": ["198.51.100.20", "198.51.100.21"]
        }
        """;

    private const string ZeekUntaggedDnsJson1 = """
        {
          "ts": 1499169252.228797,
          "uid": "CNIksN3Yr0H6OhyxD4",
          "id.orig_h": "192.168.10.5",
          "id.orig_p": 52226,
          "id.resp_h": "192.168.10.3",
          "id.resp_p": 53,
          "proto": "udp",
          "trans_id": 6824,
          "query": "en-us.appex-rf.msn.com",
          "qtype_name": "A",
          "rcode_name": "NOERROR",
          "answers": ["secure.appex-rf.msn.com.edgekey.net", "23.217.41.219"]
        }
        """;

    private const string ZeekUntaggedDnsJson2 = """
        {
          "ts": 1499169252.228801,
          "uid": "CNIksN3Yr0H6OhyxD4",
          "id.orig_h": "192.168.10.5",
          "id.orig_p": 52226,
          "id.resp_h": "192.168.10.3",
          "id.resp_p": 53,
          "proto": "udp",
          "trans_id": 6824,
          "query": "en-us.appex-rf.msn.com",
          "qtype_name": "A",
          "rcode_name": "NOERROR",
          "answers": ["secure.appex-rf.msn.com.edgekey.net", "23.217.41.219"]
        }
        """;

    [Fact]
    public void SuricataV2_QueryAndAnswer_ProduceDistinctIdentities_AndCoexistInStore()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var queryEntry = archive.Append(SuricataV2QueryJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var answerEntry = archive.Append(SuricataV2AnswerJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        var replayed = pipeline.ReplayArchive();

        Assert.Equal(2, replayed.Count);
        Assert.Equal(2, store.GetAll().Count);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Empty(pipeline.Quarantine);

        var queryEvent = Assert.Single(replayed, e => e.RawRecordRef == queryEntry.RawRecordRef);
        var answerEvent = Assert.Single(replayed, e => e.RawRecordRef == answerEntry.RawRecordRef);

        Assert.NotEqual(queryEvent.Identity.SourceRecordId, answerEvent.Identity.SourceRecordId);
        Assert.NotEqual(queryEvent.EventId, answerEvent.EventId);
        Assert.Equal(queryEvent.Correlation.CommunityId, answerEvent.Correlation.CommunityId);
    }

    [Fact]
    public void Suricata_MultipleAnswerRecordsForSameTransaction_DoNotCollide()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // Two distinct v2 empty-answer NXDOMAIN packets sharing flow_id, dns.id, rrname, rrtype, rcode, timestamp, and no tx_id;
        // they genuinely differ in the DNS header flags field ("8183" recursive vs "8583" authoritative).
        const string emptyAnswerFlags8183 = """
            {"timestamp":"2026-11-24T00:42:15.000000Z","flow_id":555,"event_type":"dns","src_ip":"198.51.100.53","src_port":53,"dest_ip":"192.0.2.10","dest_port":40000,"proto":"UDP","dns":{"version":2,"type":"answer","id":777,"flags":"8183","rrname":"missing.example","rrtype":"A","rcode":"NXDOMAIN","answers":[]}}
            """;
        const string emptyAnswerFlags8583 = """
            {"timestamp":"2026-11-24T00:42:15.000000Z","flow_id":555,"event_type":"dns","src_ip":"198.51.100.53","src_port":53,"dest_ip":"192.0.2.10","dest_port":40000,"proto":"UDP","dns":{"version":2,"type":"answer","id":777,"flags":"8583","rrname":"missing.example","rrtype":"A","rcode":"NXDOMAIN","answers":[]}}
            """;

        // Two distinct v1 answer records sharing timestamp, flow_id, dns.id, and rrname;
        // they differ in rrtype ("CNAME" vs "A") and rdata ("target.example" vs "198.51.100.99").
        const string v1AnswerCname = """
            {"timestamp":"2026-11-24T00:42:16.000000Z","flow_id":556,"event_type":"dns","src_ip":"198.51.100.53","src_port":53,"dest_ip":"192.0.2.10","dest_port":40001,"proto":"UDP","dns":{"type":"answer","id":778,"rrname":"alias.example","rrtype":"CNAME","rcode":"NOERROR","rdata":"target.example"}}
            """;
        const string v1AnswerA = """
            {"timestamp":"2026-11-24T00:42:16.000000Z","flow_id":556,"event_type":"dns","src_ip":"198.51.100.53","src_port":53,"dest_ip":"192.0.2.10","dest_port":40001,"proto":"UDP","dns":{"type":"answer","id":778,"rrname":"alias.example","rrtype":"A","rcode":"NOERROR","rdata":"198.51.100.99"}}
            """;

        var eEmpty1 = archive.Append(emptyAnswerFlags8183, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var eEmpty2 = archive.Append(emptyAnswerFlags8583, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var eV1Cname = archive.Append(v1AnswerCname, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var eV1A = archive.Append(v1AnswerA, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        Assert.NotEqual(eEmpty1.RawRecordHash, eEmpty2.RawRecordHash);
        Assert.NotEqual(eV1Cname.RawRecordHash, eV1A.RawRecordHash);

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        var events = pipeline.ReplayArchive();

        Assert.Equal(4, events.Count);
        Assert.Equal(4, store.GetAll().Count);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Empty(pipeline.Quarantine);
        Assert.Equal(4, events.Select(e => e.EventId).Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void FallbackIdentity_IsDeterministic_ExcludesTimestamps_AndUsesOriginalVerifiedRawRecordHash()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // Non-canonical key ordering and whitespace to distinguish original RawJson hash from re-serialized JSON hash.
        const string rawWithCustomFormatting =
            """{   "dns":  { "rrtype": "A", "id": 1234, "rrname": "hash-check.example", "type": "query", "version": 2 }, "proto": "UDP", "dest_port": 53, "dest_ip": "198.51.100.53", "src_port": 50505, "src_ip": "192.0.2.10", "event_type": "dns", "flow_id": 9001, "timestamp": "2026-11-24T00:42:10.123456Z" }""";

        var reserializedJson = JsonSerializer.Serialize(JsonDocument.Parse(rawWithCustomFormatting).RootElement);
        Assert.NotEqual(rawWithCustomFormatting, reserializedJson);

        var entryA = archive.Append(
            rawWithCustomFormatting,
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: DateTimeOffset.Parse("2026-11-24T00:43:00Z"));
        var entryB = archive.Append(
            rawWithCustomFormatting,
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: DateTimeOffset.Parse("2026-11-24T01:00:00Z"));
        var entryReserialized = archive.Append(
            reserializedJson,
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: DateTimeOffset.Parse("2026-11-24T00:43:00Z"));

        Assert.True(entryA.VerifyIntegrity());
        Assert.Equal(entryA.RawRecordHash, entryB.RawRecordHash);
        Assert.NotEqual(entryA.RawRecordHash, entryReserialized.RawRecordHash);

        var adapter = Adapter();
        var ingest1 = DateTimeOffset.Parse("2026-11-24T00:45:00Z");
        var ingest2 = DateTimeOffset.Parse("2026-11-24T02:00:00Z");

        var evA1 = adapter.Normalize(entryA, "norm-1", "ep-1", 0, ingest1);
        var evB2 = adapter.Normalize(entryB, "norm-2", "ep-9", 0, ingest2);
        var evReserialized = adapter.Normalize(entryReserialized, "norm-1", "ep-1", 0, ingest1);

        // Must embed the original verified RawRecordHash, not a re-serialized JSON hash.
        Assert.Contains(entryA.RawRecordHash, evA1.Identity.SourceRecordId, StringComparison.Ordinal);
        Assert.DoesNotContain(entryReserialized.RawRecordHash, evA1.Identity.SourceRecordId, StringComparison.Ordinal);
        Assert.NotEqual(evA1.EventId, evReserialized.EventId);

        // Identical raw records remain deterministic regardless of ArchivedAtUtc, ingestTimeUtc, or producer epoch.
        Assert.Equal(evA1.Identity.SourceRecordId, evB2.Identity.SourceRecordId);
        Assert.Equal(evA1.EventId, evB2.EventId);

        // Must not embed eventTime ticks/milliseconds, ArchivedAtUtc, or ingestTimeUtc timestamps in fallback identity.
        var eventTime = evA1.Time.EventTime;
        Assert.DoesNotContain(eventTime.UtcTicks.ToString(), evA1.Identity.SourceRecordId, StringComparison.Ordinal);
        Assert.DoesNotContain(eventTime.ToUnixTimeMilliseconds().ToString(), evA1.Identity.SourceRecordId, StringComparison.Ordinal);
        Assert.DoesNotContain(ingest1.UtcTicks.ToString(), evA1.Identity.SourceRecordId, StringComparison.Ordinal);
        Assert.DoesNotContain(entryA.ArchivedAtUtc.UtcTicks.ToString(), evA1.Identity.SourceRecordId, StringComparison.Ordinal);
    }

    [Fact]
    public void IdenticalRawRecords_AreDeduplicatedAsRetries()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        archive.Append(SuricataV2AnswerJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        archive.Append(SuricataV2AnswerJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        var events = pipeline.ReplayArchive();

        Assert.Equal(2, events.Count);
        Assert.Single(store.GetAll());
        Assert.Equal(1, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Empty(pipeline.Quarantine);
    }

    [Fact]
    public void DifferentRawRecords_ReceiveDistinctFallbackIdentities_AndAreNotDeduplicated()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        archive.Append(ZeekUntaggedDnsJson1, "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        archive.Append(ZeekUntaggedDnsJson2, "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());

        var events = pipeline.ReplayArchive();

        Assert.Equal(2, events.Count);
        Assert.Equal(2, store.GetAll().Count);
        Assert.Equal(0, store.DuplicateRetriesDropped);
        Assert.Equal(0, store.ConflictsDetected);
        Assert.Empty(pipeline.Quarantine);
        Assert.NotEqual(events[0].Identity.SourceRecordId, events[1].Identity.SourceRecordId);
        Assert.NotEqual(events[0].EventId, events[1].EventId);
    }

    [Fact]
    public void NativeRecordId_WhenProvided_IsPreservedVerbatim()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var suriEntry = archive.Append(
            SuricataV2QueryJson,
            "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            nativeRecordId: "sensor-native-suri-42");
        var zeekEntry = archive.Append(
            ZeekTaggedDnsJson,
            "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a",
            nativeRecordId: "sensor-native-zeek-42");

        var adapter = Adapter();
        var t = DateTimeOffset.Parse("2026-11-24T00:45:00Z");

        var suriEv = adapter.Normalize(suriEntry, "norm-1", "ep-1", 0, t);
        var zeekEv = adapter.Normalize(zeekEntry, "norm-1", "ep-1", 0, t);

        Assert.Equal("sensor-native-suri-42", suriEv.Identity.SourceRecordId);
        Assert.Equal(
            CanonicalEvent.BuildRetrySafeEventId(suriEv.Source, "sensor-native-suri-42", EventType.dns_transaction),
            suriEv.EventId);

        Assert.Equal("sensor-native-zeek-42", zeekEv.Identity.SourceRecordId);
        Assert.Equal(
            CanonicalEvent.BuildRetrySafeEventId(zeekEv.Source, "sensor-native-zeek-42", EventType.dns_transaction),
            zeekEv.EventId);
    }

    [Fact]
    public void SameNativeRecordId_WithDifferentContent_TriggersH2ConflictAndQuarantines()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string sharedNativeId = "native-dns-tx-100";
        var e1 = archive.Append(SuricataV2QueryJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a", nativeRecordId: sharedNativeId);
        var e2 = archive.Append(SuricataV2AnswerJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a", nativeRecordId: sharedNativeId);

        // Strict direct path throws EventConflictException.
        var directStore = new IdempotentEventStore();
        var directPipeline = new CanonicalNormalizationPipeline(archive, directStore, AllAdapters());
        directPipeline.ProcessArchiveEntry(e1);
        Assert.Throws<EventConflictException>(() => directPipeline.ProcessArchiveEntry(e2));

        // Replay quarantines conflicting second record and preserves original.
        var replayStore = new IdempotentEventStore();
        var replayPipeline = new CanonicalNormalizationPipeline(archive, replayStore, AllAdapters());
        var replayed = replayPipeline.ReplayArchive();

        var preserved = Assert.Single(replayed);
        Assert.Equal(e1.RawRecordHash, preserved.RawRecordHash);
        Assert.Single(replayStore.GetAll());
        Assert.Equal(1, replayStore.ConflictsDetected);
        Assert.Equal(0, replayStore.DuplicateRetriesDropped);

        var quarantined = Assert.Single(replayPipeline.Quarantine);
        Assert.Equal(nameof(EventConflictException), quarantined.ErrorType);
        Assert.Equal(e2.RawRecordRef, quarantined.RawRecordRef);
    }

    [Fact]
    public void SuricataV2_ExtractsAnswersArray_AndPopulatesAnswerDetailsAndAnswers()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(SuricataV2AnswerJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var ev = Adapter().Normalize(entry, "norm-1", "ep-1", 0, DateTimeOffset.Parse("2026-11-24T00:45:00Z"));
        ContractValidator.Validate(ev);

        var payload = Assert.IsType<DnsTransactionPayload>(ev.Payload);
        Assert.Equal("www.suricata.io", payload.QueryName);
        Assert.Equal("A", payload.QueryType);
        Assert.Equal("NOERROR", payload.ResponseCode);
        Assert.Equal(48210, payload.TransactionId);

        // Backward-compatible string Answers collection preserves rdata in order.
        Assert.Equal(new[] { "suricata.io", "192.0.2.42" }, payload.Answers);

        // Rich AnswerDetails serialized shape preserves record_name, record_type, ttl, and data.
        var payloadJson = GetSerializedPayload(ev);
        Assert.True(payloadJson.TryGetProperty("answer_details", out var detailsEl));
        Assert.Equal(JsonValueKind.Array, detailsEl.ValueKind);
        var details = detailsEl.EnumerateArray().ToList();
        Assert.Equal(2, details.Count);
        AssertAnswerDetail(details[0], "www.suricata.io", "CNAME", 3597, "suricata.io");
        AssertAnswerDetail(details[1], "suricata.io", "A", 300, "192.0.2.42");
    }

    [Fact]
    public void SuricataV1_RdataFallback_PreservesBackwardCompatibility()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(SuricataV1RdataAnswerJson, "suri-01", "boot-1", "suricata", "4.1.0", "sha256:cfg", "span-a");

        var ev = Adapter().Normalize(entry, "norm-1", "ep-1", 0, DateTimeOffset.Parse("2026-11-24T00:45:00Z"));
        ContractValidator.Validate(ev);

        var payload = Assert.IsType<DnsTransactionPayload>(ev.Payload);
        Assert.Equal("legacy.example.org", payload.QueryName);
        Assert.Equal("A", payload.QueryType);
        Assert.Equal("NOERROR", payload.ResponseCode);
        Assert.Equal(9911, payload.TransactionId);
        Assert.Equal(new[] { "198.51.100.20" }, payload.Answers);
        Assert.Equal(Direction.responder_to_initiator, ev.Network.Direction);
        Assert.True(ev.Network.InitiatorKnown);

        var payloadJson = GetSerializedPayload(ev);
        Assert.True(payloadJson.TryGetProperty("answer_details", out var detailsEl));
        Assert.Equal(JsonValueKind.Array, detailsEl.ValueKind);
        var detail = Assert.Single(detailsEl.EnumerateArray());
        AssertAnswerDetail(detail, "legacy.example.org", "A", 600, "198.51.100.20");
    }

    [Fact]
    public void SuricataV3_RequestAndResponse_ExtractsQueriesAndAnswersArrays()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var reqEntry = archive.Append(SuricataV3RequestJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var respEntry = archive.Append(SuricataV3ResponseJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var replayed = pipeline.ReplayArchive();

        Assert.Equal(2, replayed.Count);
        Assert.Equal(0, store.ConflictsDetected);

        var reqEv = Assert.Single(replayed, e => e.RawRecordRef == reqEntry.RawRecordRef);
        var respEv = Assert.Single(replayed, e => e.RawRecordRef == respEntry.RawRecordRef);

        Assert.NotEqual(reqEv.EventId, respEv.EventId);
        Assert.Equal(Direction.initiator_to_responder, reqEv.Network.Direction);
        Assert.True(reqEv.Network.InitiatorKnown);
        Assert.Equal(Direction.responder_to_initiator, respEv.Network.Direction);
        Assert.True(respEv.Network.InitiatorKnown);

        var reqPayload = Assert.IsType<DnsTransactionPayload>(reqEv.Payload);
        Assert.Equal("v3.example.org", reqPayload.QueryName);
        Assert.Equal("AAAA", reqPayload.QueryType);
        Assert.Empty(reqPayload.Answers);

        var respPayload = Assert.IsType<DnsTransactionPayload>(respEv.Payload);
        Assert.Equal("v3.example.org", respPayload.QueryName);
        Assert.Equal("AAAA", respPayload.QueryType);
        Assert.Equal("NOERROR", respPayload.ResponseCode);
        Assert.Equal(new[] { "2001:db8::10" }, respPayload.Answers);

        var respJson = GetSerializedPayload(respEv);
        Assert.True(respJson.TryGetProperty("answer_details", out var detailsEl));
        var detail = Assert.Single(detailsEl.EnumerateArray());
        AssertAnswerDetail(detail, "v3.example.org", "AAAA", 120, "2001:db8::10");
    }

    [Fact]
    public void ZeekDns_SupportsTaggedAndUntaggedRecords_AndExtractsAnswers()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var tagged = archive.Append(ZeekTaggedDnsJson, "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        var untagged = archive.Append(ZeekUntaggedDnsJson1, "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a");

        var adapter = Adapter();
        Assert.True(adapter.CanHandle(tagged));
        Assert.True(adapter.CanHandle(untagged));

        var t = DateTimeOffset.Parse("2026-11-24T00:45:00Z");
        var evTagged = adapter.Normalize(tagged, "norm-1", "ep-1", 0, t);
        var evUntagged = adapter.Normalize(untagged, "norm-1", "ep-1", 0, t);

        ContractValidator.Validate(evTagged);
        ContractValidator.Validate(evUntagged);

        var taggedPayload = Assert.IsType<DnsTransactionPayload>(evTagged.Payload);
        Assert.Equal("example.org", taggedPayload.QueryName);
        Assert.Equal("A", taggedPayload.QueryType);
        Assert.Equal("NOERROR", taggedPayload.ResponseCode);
        Assert.Equal(4211, taggedPayload.TransactionId);
        Assert.Equal(new[] { "198.51.100.20", "198.51.100.21" }, taggedPayload.Answers);

        var taggedJson = GetSerializedPayload(evTagged);
        Assert.True(taggedJson.TryGetProperty("answer_details", out var detailsEl));
        Assert.Equal(JsonValueKind.Null, detailsEl.ValueKind);

        var untaggedPayload = Assert.IsType<DnsTransactionPayload>(evUntagged.Payload);
        Assert.Equal(new[] { "secure.appex-rf.msn.com.edgekey.net", "23.217.41.219" }, untaggedPayload.Answers);
    }

    [Fact]
    public void DirectionAndInitiatorKnown_AreDerivedFromEventType_AcrossZeekAndSuricata()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();
        var t = DateTimeOffset.Parse("2026-11-24T00:45:00Z");

        const string suriMissingType = """
            {"timestamp":"2026-11-24T00:42:10Z","flow_id":1001,"event_type":"dns","src_ip":"192.0.2.10","src_port":54321,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{"id":10,"rrname":"no-type.example","rrtype":"A"}}
            """;
        const string suriUnknownType = """
            {"timestamp":"2026-11-24T00:42:10Z","flow_id":1002,"event_type":"dns","src_ip":"192.0.2.10","src_port":54321,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{"type":"unexpected","id":11,"rrname":"weird-type.example","rrtype":"A"}}
            """;

        var zeekEv = adapter.Normalize(archive.Append(ZeekTaggedDnsJson, "z1", "b1", "zeek", "6.0", "h", "p1"), "n", "e", 0, t);
        var v2QueryEv = adapter.Normalize(archive.Append(SuricataV2QueryJson, "s1", "b1", "suricata", "8.0", "h", "p1"), "n", "e", 0, t);
        var v2AnswerEv = adapter.Normalize(archive.Append(SuricataV2AnswerJson, "s1", "b1", "suricata", "8.0", "h", "p1"), "n", "e", 0, t);
        var v3ReqEv = adapter.Normalize(archive.Append(SuricataV3RequestJson, "s1", "b1", "suricata", "8.0", "h", "p1"), "n", "e", 0, t);
        var v3RespEv = adapter.Normalize(archive.Append(SuricataV3ResponseJson, "s1", "b1", "suricata", "8.0", "h", "p1"), "n", "e", 0, t);
        var missingTypeEv = adapter.Normalize(archive.Append(suriMissingType, "s1", "b1", "suricata", "8.0", "h", "p1"), "n", "e", 0, t);
        var unknownTypeEv = adapter.Normalize(archive.Append(suriUnknownType, "s1", "b1", "suricata", "8.0", "h", "p1"), "n", "e", 0, t);

        foreach (var ev in new[] { zeekEv, v2QueryEv, v2AnswerEv, v3ReqEv, v3RespEv, missingTypeEv, unknownTypeEv })
            ContractValidator.Validate(ev);

        Assert.Equal((Direction.initiator_to_responder, true), (zeekEv.Network.Direction, zeekEv.Network.InitiatorKnown));
        Assert.Equal((Direction.initiator_to_responder, true), (v2QueryEv.Network.Direction, v2QueryEv.Network.InitiatorKnown));
        Assert.Equal((Direction.responder_to_initiator, true), (v2AnswerEv.Network.Direction, v2AnswerEv.Network.InitiatorKnown));
        Assert.Equal((Direction.initiator_to_responder, true), (v3ReqEv.Network.Direction, v3ReqEv.Network.InitiatorKnown));
        Assert.Equal((Direction.responder_to_initiator, true), (v3RespEv.Network.Direction, v3RespEv.Network.InitiatorKnown));
        Assert.Equal((Direction.unknown, false), (missingTypeEv.Network.Direction, missingTypeEv.Network.InitiatorKnown));
        Assert.Equal((Direction.unknown, false), (unknownTypeEv.Network.Direction, unknownTypeEv.Network.InitiatorKnown));
    }

    [Fact]
    public void IncompleteOrMalformedDnsPayloads_DoNotCrash_AndQuarantineInvalidStructure()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // 1. Missing "dns" object on Suricata DNS event -> quarantined on ReplayArchive; valid events still ingested.
        const string missingDnsObject = """
            {"timestamp":"2026-11-24T00:42:10Z","flow_id":2001,"event_type":"dns","src_ip":"192.0.2.10","dest_ip":"198.51.100.53"}
            """;

        // 2. Null proto, null rrname, non-object/null elements in answers[], and missing rdata -> must not throw NullReferenceException.
        const string nullFieldsAndPartialAnswers = """
            {"timestamp":"2026-11-24T00:42:11Z","flow_id":2002,"event_type":"dns","src_ip":"198.51.100.53","src_port":53,"dest_ip":"192.0.2.10","dest_port":50000,"proto":null,"dns":{"version":2,"type":"answer","id":55,"tx_id":null,"rrname":null,"rrtype":"A","rcode":null,"answers":[null,{"rrtype":"A","ttl":"not-an-int"},{"rrname":"ok.example","rrtype":"A","ttl":60,"rdata":"198.51.100.77"}]}}
            """;

        // 3. Out-of-scope dns.grouped only (without answers[] or rdata) -> handled cleanly without parsing grouped.
        const string groupedOnly = """
            {"timestamp":"2026-11-24T00:42:12Z","flow_id":2003,"event_type":"dns","src_ip":"198.51.100.53","src_port":53,"dest_ip":"192.0.2.10","dest_port":50001,"proto":"UDP","dns":{"version":2,"type":"answer","id":56,"rrname":"grouped.example","rrtype":"A","rcode":"NOERROR","grouped":{"a":["198.51.100.88"]}}}
            """;

        var badEntry = archive.Append(missingDnsObject, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        archive.Append(nullFieldsAndPartialAnswers, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        var groupedEntry = archive.Append(groupedOnly, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var replayed = pipeline.ReplayArchive();

        Assert.Equal(2, replayed.Count);
        Assert.Equal(2, store.GetAll().Count);

        var quarantined = Assert.Single(pipeline.Quarantine);
        Assert.Equal(badEntry.RawRecordRef, quarantined.RawRecordRef);
        Assert.Equal(nameof(FormatException), quarantined.ErrorType);

        var partialEv = Assert.Single(replayed, e => e.Correlation.NativeFlowId == "2002");
        Assert.Equal("udp", partialEv.Network.IpProtocol);
        var partialPayload = Assert.IsType<DnsTransactionPayload>(partialEv.Payload);
        Assert.Equal(new[] { "198.51.100.77" }, partialPayload.Answers);
        var partialJson = GetSerializedPayload(partialEv);
        Assert.True(partialJson.TryGetProperty("answer_details", out var partialDetails));
        var partialDetail = Assert.Single(partialDetails.EnumerateArray());
        AssertAnswerDetail(partialDetail, "ok.example", "A", 60, "198.51.100.77");

        var groupedEv = Assert.Single(replayed, e => e.RawRecordRef == groupedEntry.RawRecordRef);
        var groupedPayload = Assert.IsType<DnsTransactionPayload>(groupedEv.Payload);
        Assert.Empty(groupedPayload.Answers);
    }

    [Fact]
    public void NormalizedDnsEvent_UsesSchemaVersion110_AndPreservesEventIdsAcrossReplay()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        archive.Append(ZeekTaggedDnsJson, "zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        archive.Append(SuricataV1RdataAnswerJson, "suri-01", "boot-1", "suricata", "4.1.0", "sha256:cfg", "span-a");
        archive.Append(SuricataV2QueryJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        archive.Append(SuricataV2AnswerJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        archive.Append(SuricataV3RequestJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");
        archive.Append(SuricataV3ResponseJson, "suri-01", "boot-1", "suricata", "8.0.0", "sha256:cfg", "span-a");

        var pipelineRun1 = new CanonicalNormalizationPipeline(
            archive, new IdempotentEventStore(), AllAdapters(),
            producerId: "norm-a", producerEpoch: "epoch-1");
        var replayStore = new IdempotentEventStore();
        var pipelineRun2 = new CanonicalNormalizationPipeline(
            archive, replayStore, AllAdapters(),
            producerId: "norm-a", producerEpoch: "epoch-2");

        var run1Events = pipelineRun1.ReplayArchive();
        var run2First = pipelineRun2.ReplayArchive();
        var run2Second = pipelineRun2.ReplayArchive();

        Assert.Equal("1.2.0", ContractVersions.CanonicalSchemaVersion);
        Assert.Equal(6, run1Events.Count);
        Assert.All(run1Events, ev => Assert.Equal("1.2.0", ev.SchemaVersion));

        Assert.Equal(
            run1Events.Select(e => e.EventId).ToArray(),
            run2First.Select(e => e.EventId).ToArray());

        Assert.Equal(6, replayStore.GetAll().Count);
        Assert.Equal(6, replayStore.DuplicateRetriesDropped);
        Assert.Equal(0, replayStore.ConflictsDetected);
        Assert.Equal(run2First.Select(e => e.EventId), run2Second.Select(e => e.EventId));
    }
}
