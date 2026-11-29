using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Streaming;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class FlowEventTimeTests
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

    private static ZeekConnAdapter ZeekAdapter() => new();
    private static SuricataEveFlowAdapter SuricataAdapter() => new();

    private static readonly DateTimeOffset ArchivedUtc = DateTimeOffset.Parse("2026-11-29T10:15:00Z");
    private static readonly DateTimeOffset IngestUtc = DateTimeOffset.Parse("2026-11-29T10:15:05Z");

    private static JsonElement GetSerializedPayload(CanonicalEvent ev)
    {
        using var doc = JsonDocument.Parse(ev.ToJson());
        return doc.RootElement.GetProperty("payload").Clone();
    }

    private static void AssertJsonTimestamp(JsonElement payloadJson, string propertyName, DateTimeOffset? expectedUtc)
    {
        Assert.True(
            payloadJson.TryGetProperty(propertyName, out var prop),
            $"Expected serialized payload to contain property '{propertyName}'.");

        if (expectedUtc is null)
        {
            Assert.Equal(JsonValueKind.Null, prop.ValueKind);
        }
        else
        {
            Assert.Equal(JsonValueKind.String, prop.ValueKind);
            var actual = DateTimeOffset.Parse(prop.GetString()!).ToUniversalTime();
            Assert.Equal(expectedUtc.Value.ToUniversalTime(), actual);
        }
    }

    // -------------------------------------------------------------------------
    // 1. Zeek — positive, zero, and missing duration
    // -------------------------------------------------------------------------

    [Fact]
    public void Zeek_WithPositiveDuration_SetsFlowStartAndEnd_AndUsesFlowEndAsEventTime()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // Start: 2026-11-29T10:00:00Z (Unix epoch 1795946400), duration: 600.5s -> End: 2026-11-29T10:10:00.500Z
        const string zeekJson = """
            {
              "_log_type": "conn",
              "ts": 1795946400.0,
              "uid": "CZeekLong01",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 51432,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 443,
              "proto": "tcp",
              "service": "ssl",
              "duration": 600.5,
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

        var entry = archive.Append(zeekJson, "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = ZeekAdapter().Normalize(entry, "norm-1", "ep-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var expectedStart = DateTimeOffset.UnixEpoch.AddSeconds(1795946400);
        var expectedEnd = expectedStart.AddSeconds(600.5);

        Assert.Equal(expectedEnd, ev.Time.EventTime);
        var payload = Assert.IsType<FlowSummaryPayload>(ev.Payload);
        Assert.Equal(600.5, payload.DurationSeconds);

        var payloadJson = GetSerializedPayload(ev);
        AssertJsonTimestamp(payloadJson, "flow_start_time", expectedStart);
        AssertJsonTimestamp(payloadJson, "flow_end_time", expectedEnd);
    }

    [Fact]
    public void Zeek_WithZeroDuration_SetsFlowStartAndEndEqual_AndDurationZero()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string zeekZeroDuration = """
            {
              "_log_type": "conn",
              "ts": 1795946400.250,
              "uid": "CZeekZero01",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 51433,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 53,
              "proto": "udp",
              "duration": 0.0,
              "orig_pkts": 1,
              "resp_pkts": 1,
              "conn_state": "SF"
            }
            """;

        var entry = archive.Append(zeekZeroDuration, "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = ZeekAdapter().Normalize(entry, "norm-1", "ep-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var expectedTs = DateTimeOffset.UnixEpoch.AddTicks((long)Math.Round(1795946400.250 * TimeSpan.TicksPerSecond));

        Assert.Equal(expectedTs, ev.Time.EventTime);
        var payload = Assert.IsType<FlowSummaryPayload>(ev.Payload);
        Assert.Equal(0.0, payload.DurationSeconds);

        var payloadJson = GetSerializedPayload(ev);
        AssertJsonTimestamp(payloadJson, "flow_start_time", expectedTs);
        AssertJsonTimestamp(payloadJson, "flow_end_time", expectedTs);
    }

    [Fact]
    public void Zeek_WithoutDuration_KeepsFlowEndNull_AndFallsBackEventTimeToTs()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string zeekNoDuration = """
            {
              "_log_type": "conn",
              "ts": 1795946400.5,
              "uid": "CZeekNoDur01",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 5353,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 5353,
              "proto": "udp",
              "conn_state": "OTH",
              "orig_pkts": 1,
              "resp_pkts": 0
            }
            """;

        var entry = archive.Append(zeekNoDuration, "zeek-01", "b1", "zeek", "6.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: ArchivedUtc);
        var ev = ZeekAdapter().Normalize(entry, "norm-1", "ep-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var expectedTs = DateTimeOffset.UnixEpoch.AddTicks((long)Math.Round(1795946400.5 * TimeSpan.TicksPerSecond));

        Assert.Equal(expectedTs, ev.Time.EventTime);
        var payload = Assert.IsType<FlowSummaryPayload>(ev.Payload);
        Assert.Null(payload.DurationSeconds);

        var payloadJson = GetSerializedPayload(ev);
        AssertJsonTimestamp(payloadJson, "flow_start_time", expectedTs);
        AssertJsonTimestamp(payloadJson, "flow_end_time", null);
    }

    // -------------------------------------------------------------------------
    // 2. Suricata — all 6 timestamp combinations
    // -------------------------------------------------------------------------

    [Fact]
    public void Suricata_Case1_WithStartAndEnd_UsesFlowEndAsEventTime_AndPreservesAgeOrComputesDuration()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = SuricataAdapter();

        // Both start, end, and age present -> EventTime = flow.end (not timestamp), DurationSeconds = flow.age.
        const string withAge = """
            {
              "timestamp": "2026-11-29T10:10:05.000Z",
              "flow_id": 1001,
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
                "start": "2026-11-29T10:00:00.000Z",
                "end": "2026-11-29T10:10:00.500Z",
                "age": 600,
                "state": "closed"
              }
            }
            """;

        // Start and end present, age absent -> DurationSeconds computed as (end - start).TotalSeconds = 600.5.
        const string withoutAge = """
            {
              "timestamp": "2026-11-29T10:10:05.000Z",
              "flow_id": 1002,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51433,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "flow": {
                "start": "2026-11-29T10:00:00.000Z",
                "end": "2026-11-29T10:10:00.500Z",
                "state": "closed"
              }
            }
            """;

        var evWithAge = adapter.Normalize(archive.Append(withAge, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc), "n", "e", 0, IngestUtc);
        var evWithoutAge = adapter.Normalize(archive.Append(withoutAge, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc), "n", "e", 0, IngestUtc);

        var expectedStart = DateTimeOffset.Parse("2026-11-29T10:00:00.000Z");
        var expectedEnd = DateTimeOffset.Parse("2026-11-29T10:10:00.500Z");

        Assert.Equal(expectedEnd, evWithAge.Time.EventTime);
        Assert.Equal(600.0, Assert.IsType<FlowSummaryPayload>(evWithAge.Payload).DurationSeconds);
        AssertJsonTimestamp(GetSerializedPayload(evWithAge), "flow_start_time", expectedStart);
        AssertJsonTimestamp(GetSerializedPayload(evWithAge), "flow_end_time", expectedEnd);

        Assert.Equal(expectedEnd, evWithoutAge.Time.EventTime);
        Assert.Equal(600.5, Assert.IsType<FlowSummaryPayload>(evWithoutAge.Payload).DurationSeconds);
        AssertJsonTimestamp(GetSerializedPayload(evWithoutAge), "flow_start_time", expectedStart);
        AssertJsonTimestamp(GetSerializedPayload(evWithoutAge), "flow_end_time", expectedEnd);
    }

    [Fact]
    public void Suricata_Case2_WithStartAndAgeWithoutEnd_ComputesFlowEndAndEventTime()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "timestamp": "2026-11-29T10:10:05.000Z",
              "flow_id": 1003,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51434,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "flow": {
                "start": "2026-11-29T10:00:00.000Z",
                "age": 120.5,
                "state": "closed"
              }
            }
            """;

        var ev = SuricataAdapter().Normalize(archive.Append(json, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc), "n", "e", 0, IngestUtc);

        var expectedStart = DateTimeOffset.Parse("2026-11-29T10:00:00.000Z");
        var expectedEnd = expectedStart.AddSeconds(120.5);

        Assert.Equal(expectedEnd, ev.Time.EventTime);
        Assert.Equal(120.5, Assert.IsType<FlowSummaryPayload>(ev.Payload).DurationSeconds);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_start_time", expectedStart);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_end_time", expectedEnd);
    }

    [Fact]
    public void Suricata_Case3_WithEndOnlyWithoutStart_KeepsFlowStartNull_AndUsesFlowEndAsEventTime()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "timestamp": "2026-11-29T10:10:05.000Z",
              "flow_id": 1004,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51435,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "flow": {
                "end": "2026-11-29T10:10:00.000Z",
                "age": 45,
                "state": "closed"
              }
            }
            """;

        var ev = SuricataAdapter().Normalize(archive.Append(json, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc), "n", "e", 0, IngestUtc);
        var expectedEnd = DateTimeOffset.Parse("2026-11-29T10:10:00.000Z");

        Assert.Equal(expectedEnd, ev.Time.EventTime);
        Assert.Equal(45.0, Assert.IsType<FlowSummaryPayload>(ev.Payload).DurationSeconds);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_start_time", null);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_end_time", expectedEnd);
    }

    [Fact]
    public void Suricata_Case4_LegacyTimestampAndAgeWithoutStartOrEnd_DerivesFlowStartFromTimestamp()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "timestamp": "2026-11-29T10:10:00.000Z",
              "flow_id": 1005,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51436,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "flow": {
                "age": 1.8,
                "state": "established"
              }
            }
            """;

        var ev = SuricataAdapter().Normalize(archive.Append(json, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc), "n", "e", 0, IngestUtc);
        var expectedEnd = DateTimeOffset.Parse("2026-11-29T10:10:00.000Z");
        var expectedStart = expectedEnd.AddSeconds(-1.8);

        Assert.Equal(expectedEnd, ev.Time.EventTime);
        Assert.Equal(1.8, Assert.IsType<FlowSummaryPayload>(ev.Payload).DurationSeconds);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_start_time", expectedStart);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_end_time", expectedEnd);
    }

    [Fact]
    public void Suricata_Case5_LegacyTimestampOnly_KeepsFlowStartNull_AndUsesTimestampAsFlowEnd()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "timestamp": "2026-11-29T10:10:00.000Z",
              "flow_id": 1006,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51437,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "flow": {
                "state": "closed"
              }
            }
            """;

        var ev = SuricataAdapter().Normalize(archive.Append(json, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc), "n", "e", 0, IngestUtc);
        var expectedTs = DateTimeOffset.Parse("2026-11-29T10:10:00.000Z");

        Assert.Equal(expectedTs, ev.Time.EventTime);
        Assert.Null(Assert.IsType<FlowSummaryPayload>(ev.Payload).DurationSeconds);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_start_time", null);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_end_time", expectedTs);
    }

    [Fact]
    public void Suricata_Case6_WithStartOnlyWithoutEndOrAge_KeepsFlowEndNull_AndFallsBackEventTimeToTimestamp()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string json = """
            {
              "timestamp": "2026-11-29T10:10:02.000Z",
              "flow_id": 1007,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51438,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "flow": {
                "start": "2026-11-29T10:00:00.000Z",
                "state": "closed"
              }
            }
            """;

        var ev = SuricataAdapter().Normalize(archive.Append(json, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc), "n", "e", 0, IngestUtc);

        var expectedStart = DateTimeOffset.Parse("2026-11-29T10:00:00.000Z");
        var expectedEventTime = DateTimeOffset.Parse("2026-11-29T10:10:02.000Z");

        Assert.Equal(expectedEventTime, ev.Time.EventTime);
        Assert.Null(Assert.IsType<FlowSummaryPayload>(ev.Payload).DurationSeconds);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_start_time", expectedStart);
        AssertJsonTimestamp(GetSerializedPayload(ev), "flow_end_time", null);
    }

    // -------------------------------------------------------------------------
    // 3. ObservedTime stability
    // -------------------------------------------------------------------------

    [Fact]
    public void ObservedTime_RemainsObservedTimeOrArchivedAtUtc_AndNeverFallsBackToRecordTimestamp()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        const string suriNoObserved = """
            {
              "timestamp": "2026-11-29T10:10:02.000Z",
              "flow_id": 2001,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51432,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "flow": {
                "start": "2026-11-29T10:00:00.000Z",
                "end": "2026-11-29T10:10:00.000Z"
              }
            }
            """;

        const string zeekWithObserved = """
            {
              "_log_type": "conn",
              "ts": 1795946400.0,
              "observed_time": "2026-11-29T10:10:01.000Z",
              "uid": "CObs01",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 51432,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 443,
              "proto": "tcp",
              "duration": 600.0,
              "conn_state": "SF"
            }
            """;

        var suriEv = SuricataAdapter().Normalize(
            archive.Append(suriNoObserved, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc),
            "n", "e", 0, IngestUtc);
        var zeekEv = ZeekAdapter().Normalize(
            archive.Append(zeekWithObserved, "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc),
            "n", "e", 0, IngestUtc);

        // Suricata ObservedTime must fall back to ArchivedAtUtc (10:15:00Z), NOT root.timestamp (10:10:02Z).
        Assert.Equal(ArchivedUtc, suriEv.Time.ObservedTime);
        Assert.Equal(DateTimeOffset.Parse("2026-11-29T10:10:01.000Z"), zeekEv.Time.ObservedTime);
    }

    // -------------------------------------------------------------------------
    // 4. Unified EventTime impact on BoundedLatenessRouter & EventCorrelator
    // -------------------------------------------------------------------------

    [Fact]
    public void LongLivedFlow_ZeekAndSuricata_ShareUnifiedEventTime_StayOnTimeInRouter_AndCorrelateTogether()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        // Same 10-minute TCP flow (10:00:00Z -> 10:10:00Z) seen by both Suricata and Zeek on the same observation domain.
        const string suriLongFlow = """
            {
              "timestamp": "2026-11-29T10:10:02.000Z",
              "flow_id": 999001,
              "event_type": "flow",
              "src_ip": "192.0.2.10",
              "src_port": 51432,
              "dest_ip": "198.51.100.20",
              "dest_port": 443,
              "proto": "TCP",
              "app_proto": "tls",
              "flow": {
                "pkts_toserver": 100,
                "pkts_toclient": 120,
                "bytes_toserver": 15000,
                "bytes_toclient": 85000,
                "start": "2026-11-29T10:00:00.000Z",
                "end": "2026-11-29T10:10:00.000Z",
                "age": 600,
                "state": "closed"
              }
            }
            """;

        // Unix epoch 1795946400 == 2026-11-29T10:00:00Z, duration 600s -> ends 2026-11-29T10:10:00Z.
        const string zeekLongFlow = """
            {
              "_log_type": "conn",
              "ts": 1795946400.0,
              "uid": "CLongFlow999",
              "id.orig_h": "192.0.2.10",
              "id.orig_p": 51432,
              "id.resp_h": "198.51.100.20",
              "id.resp_p": 443,
              "proto": "tcp",
              "service": "ssl",
              "duration": 600.0,
              "orig_bytes": 15000,
              "resp_bytes": 85000,
              "orig_ip_bytes": 18000,
              "resp_ip_bytes": 89000,
              "orig_pkts": 100,
              "resp_pkts": 120,
              "conn_state": "SF",
              "history": "ShADadFf"
            }
            """;

        var suriEv = SuricataAdapter().Normalize(
            archive.Append(suriLongFlow, "suri-01", "b1", "suricata", "8.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc),
            "n", "e", 0, IngestUtc);
        var zeekEv = ZeekAdapter().Normalize(
            archive.Append(zeekLongFlow, "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc),
            "n", "e", 0, IngestUtc);

        // Verify correlation prerequisites match.
        Assert.NotNull(suriEv.Correlation.CommunityId);
        Assert.Equal(suriEv.Correlation.CommunityId, zeekEv.Correlation.CommunityId);
        Assert.Equal(suriEv.Correlation.ObservationDomain, zeekEv.Correlation.ObservationDomain);
        Assert.Equal(suriEv.Network.IpProtocol, zeekEv.Network.IpProtocol);

        // Both flow summaries must share the unified flow-end EventTime (10:10:00Z).
        var expectedEnd = DateTimeOffset.Parse("2026-11-29T10:10:00.000Z");
        Assert.Equal(expectedEnd, suriEv.Time.EventTime);
        Assert.Equal(expectedEnd, zeekEv.Time.EventTime);

        // BoundedLatenessRouter: after Suricata advances watermark, Zeek must NOT be evicted as TooLateRouted.
        var router = new BoundedLatenessRouter(watermarkLag: TimeSpan.FromSeconds(10), allowedLateness: TimeSpan.FromSeconds(30));
        var d1 = router.Evaluate(suriEv);
        var d2 = router.Evaluate(zeekEv);

        Assert.Equal(LatenessDisposition.OnTime, d1.Disposition);
        Assert.Equal(LatenessDisposition.OnTime, d2.Disposition);
        Assert.Empty(router.LateEventStream);

        // EventCorrelator: with a 60-second window, both events must land in a SINGLE correlation group.
        var groups = EventCorrelator.GroupBySafeCorrelationKey(new[] { suriEv, zeekEv }, TimeSpan.FromSeconds(60));
        var singleGroup = Assert.Single(groups);
        Assert.Equal(2, singleGroup.Value.Count);
    }

    // -------------------------------------------------------------------------
    // 5. Strict validation, overflow protection, and Quarantine
    // -------------------------------------------------------------------------

    [Fact]
    public void InvalidOrNegativeTimingFields_AndEndBeforeStartEvenWithValidAge_AreQuarantined()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var badEntries = new[]
        {
            // Zeek negative duration
            archive.Append("""{"_log_type":"conn","ts":1795946400.0,"uid":"BadZ1","id.orig_h":"192.0.2.10","id.resp_h":"198.51.100.20","proto":"tcp","duration":-1.5}""", "z1", "b1", "zeek", "6.0", "h", "span-a"),
            // Zeek non-numeric duration
            archive.Append("""{"_log_type":"conn","ts":1795946400.0,"uid":"BadZ2","id.orig_h":"192.0.2.10","id.resp_h":"198.51.100.20","proto":"tcp","duration":"fast"}""", "z1", "b1", "zeek", "6.0", "h", "span-a"),
            // Suricata negative age
            archive.Append("""{"timestamp":"2026-11-29T10:10:00Z","flow_id":3001,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"age":-2.0}}""", "s1", "b1", "suricata", "8.0", "h", "span-a"),
            // Suricata non-numeric age
            archive.Append("""{"timestamp":"2026-11-29T10:10:00Z","flow_id":3002,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"age":"ten"}}""", "s1", "b1", "suricata", "8.0", "h", "span-a"),
            // Suricata flow.end < flow.start EVEN WHEN valid flow.age is present
            archive.Append("""{"timestamp":"2026-11-29T10:10:05Z","flow_id":3003,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"start":"2026-11-29T10:05:00Z","end":"2026-11-29T10:00:00Z","age":5}}""", "s1", "b1", "suricata", "8.0", "h", "span-a"),
            // Suricata flow.start missing timezone offset
            archive.Append("""{"timestamp":"2026-11-29T10:10:05Z","flow_id":3004,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"start":"2026-11-29T10:00:00","end":"2026-11-29T10:05:00Z"}}""", "s1", "b1", "suricata", "8.0", "h", "span-a"),
            // Suricata flow.end invalid type (boolean)
            archive.Append("""{"timestamp":"2026-11-29T10:10:05Z","flow_id":3005,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"start":"2026-11-29T10:00:00Z","end":true}}""", "s1", "b1", "suricata", "8.0", "h", "span-a"),
            // Suricata non-object "flow"
            archive.Append("""{"timestamp":"2026-11-29T10:10:05Z","flow_id":3006,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":"corrupt"}""", "s1", "b1", "suricata", "8.0", "h", "span-a")
        };

        var validEntry = archive.Append(
            """{"timestamp":"2026-11-29T10:10:05Z","flow_id":3099,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"start":"2026-11-29T10:00:00Z","end":"2026-11-29T10:10:00Z","age":600}}""",
            "s1", "b1", "suricata", "8.0", "h", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var replayed = pipeline.ReplayArchive();

        var ok = Assert.Single(replayed);
        Assert.Equal(validEntry.RawRecordRef, ok.RawRecordRef);
        Assert.Single(store.GetAll());

        Assert.Equal(badEntries.Length, pipeline.Quarantine.Count);
        Assert.All(pipeline.Quarantine, q => Assert.Equal(nameof(FormatException), q.ErrorType));
    }

    [Fact]
    public void TimestampArithmeticOverflow_InZeekAndSuricata_IsQuarantinedWithoutCrashingReplay()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);

        var overflowEntries = new[]
        {
            // Zeek ts + huge duration overflows DateTimeOffset.MaxValue
            archive.Append("""{"_log_type":"conn","ts":1795946400.0,"uid":"OvZ1","id.orig_h":"192.0.2.10","id.resp_h":"198.51.100.20","proto":"tcp","duration":1e20}""", "z1", "b1", "zeek", "6.0", "h", "span-a"),
            // Suricata start + huge age overflows DateTimeOffset.MaxValue
            archive.Append("""{"timestamp":"2026-11-29T10:10:05Z","flow_id":4001,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"start":"2026-11-29T10:00:00Z","age":1e20}}""", "s1", "b1", "suricata", "8.0", "h", "span-a"),
            // Suricata timestamp - huge age underflows DateTimeOffset.MinValue
            archive.Append("""{"timestamp":"2026-11-29T10:10:05Z","flow_id":4002,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","proto":"TCP","flow":{"age":1e20}}""", "s1", "b1", "suricata", "8.0", "h", "span-a")
        };

        var validEntry = archive.Append(
            """{"_log_type":"conn","ts":1795946400.0,"uid":"OkAfterOv","id.orig_h":"192.0.2.10","id.resp_h":"198.51.100.20","proto":"tcp","duration":10.0}""",
            "z1", "b1", "zeek", "6.0", "h", "span-a");

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, AllAdapters());
        var replayed = pipeline.ReplayArchive();

        var ok = Assert.Single(replayed);
        Assert.Equal(validEntry.RawRecordRef, ok.RawRecordRef);
        Assert.Equal(overflowEntries.Length, pipeline.Quarantine.Count);
        Assert.All(pipeline.Quarantine, q => Assert.Equal(nameof(FormatException), q.ErrorType));
    }

    // -------------------------------------------------------------------------
    // 6. Schema 1.2.0, legacy 1.1.0 compatibility, and JSON serialization
    // -------------------------------------------------------------------------

    [Fact]
    public void Schema120_AndLegacy110Compatibility_AndJsonSerialization_WorkEndToEnd()
    {
        // 1. CanonicalSchemaVersion bumped to 1.2.0.
        Assert.Equal("1.2.0", ContractVersions.CanonicalSchemaVersion);

        // 2. Legacy 6-argument FlowSummaryPayload constructor remains source-compatible.
        var legacyConstructed = new FlowSummaryPayload(FlowStage.final, 1.5, "SF", "ShADadFf", true, "tls");
        Assert.Equal(1.5, legacyConstructed.DurationSeconds);

        // 3. Legacy 1.1.0 event still passes ContractValidator (minor version compatibility).
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(
            """{"_log_type":"conn","ts":1795946400.0,"uid":"CSchema01","id.orig_h":"192.0.2.10","id.resp_h":"198.51.100.20","proto":"tcp","conn_state":"SF"}""",
            "zeek-01", "b1", "zeek", "6.0.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);

        var ev = ZeekAdapter().Normalize(entry, "n", "e", 0, IngestUtc);
        Assert.Equal("1.2.0", ev.SchemaVersion);
        ContractValidator.Validate(ev);
        ContractValidator.Validate(ev with { SchemaVersion = "1.1.0" });

        // 4. Both flow_start_time and flow_end_time appear in serialized JSON even when flow_end_time is null.
        var payloadJson = GetSerializedPayload(ev);
        AssertJsonTimestamp(payloadJson, "flow_start_time", DateTimeOffset.UnixEpoch.AddSeconds(1795946400));
        AssertJsonTimestamp(payloadJson, "flow_end_time", null);

        // 5. Deserializing legacy JSON without flow_start_time / flow_end_time succeeds cleanly.
        const string legacyFlowSummaryJson = """
            {
              "payload_kind": "flow_summary",
              "stage": "final",
              "duration_seconds": 2.5,
              "conn_state": "SF",
              "history": "ShADadFf",
              "is_final": true,
              "app_protocol": "tls"
            }
            """;
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
        var deserialized = JsonSerializer.Deserialize<CanonicalPayload>(legacyFlowSummaryJson, options);
        var legacyDeserialized = Assert.IsType<FlowSummaryPayload>(deserialized);
        Assert.Equal(2.5, legacyDeserialized.DurationSeconds);
        Assert.Equal("SF", legacyDeserialized.ConnState);
    }
}
