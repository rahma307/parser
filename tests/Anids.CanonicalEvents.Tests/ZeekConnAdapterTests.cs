using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ZeekConnAdapterTests
{
    private static readonly DateTimeOffset ArchivedUtc = DateTimeOffset.Parse("2026-11-29T10:15:00Z");
    private static readonly DateTimeOffset IngestUtc = DateTimeOffset.Parse("2026-11-29T10:15:05Z");

    [Fact]
    public void CanHandle_AcceptsTaggedAndUntaggedConnLogs_AndRejectsOtherUntaggedZeekLogs()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = new ZeekConnAdapter();

        var taggedConn = archive.Append("""{"_log_type":"conn","ts":1795946400.0,"uid":"C1","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2","proto":"tcp"}""", "z1", "b1", "zeek", "6.0", "h", "span-a");
        var untaggedConn = archive.Append("""{"ts":1795946400.0,"uid":"C2","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2","proto":"tcp","conn_state":"SF","history":"ShADadFf"}""", "z1", "b1", "zeek", "6.0", "h", "span-a");

        // Untagged non-conn Zeek logs carrying uid + id.* must be rejected (M1).
        var untaggedHttp = archive.Append("""{"ts":1795946400.0,"uid":"CHttp1","id.orig_h":"10.0.0.1","id.orig_p":50000,"id.resp_h":"10.0.0.2","id.resp_p":80,"method":"GET","host":"example.org","uri":"/"}""", "z1", "b1", "zeek", "6.0", "h", "span-a");
        var untaggedDns = archive.Append("""{"ts":1795946400.0,"uid":"CDns1","id.orig_h":"10.0.0.1","id.resp_h":"8.8.8.8","proto":"udp","query":"example.org","trans_id":42}""", "z1", "b1", "zeek", "6.0", "h", "span-a");
        var untaggedSsl = archive.Append("""{"ts":1795946400.0,"uid":"CSsl1","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2","server_name":"example.org","ssl_history":"Csx"}""", "z1", "b1", "zeek", "6.0", "h", "span-a");
        var untaggedStats = archive.Append("""{"ts":1795946400.0,"peer":"worker-1","pkts_proc":1000,"pkts_dropped":0}""", "z1", "b1", "zeek", "6.0", "h", "span-a");
        var taggedOther = archive.Append("""{"_log_type":"http","ts":1795946400.0,"uid":"CHttp2","conn_state":"SF"}""", "z1", "b1", "zeek", "6.0", "h", "span-a");

        Assert.True(adapter.CanHandle(taggedConn));
        Assert.True(adapter.CanHandle(untaggedConn));

        Assert.False(adapter.CanHandle(untaggedHttp));
        Assert.False(adapter.CanHandle(untaggedDns));
        Assert.False(adapter.CanHandle(untaggedSsl));
        Assert.False(adapter.CanHandle(untaggedStats));
        Assert.False(adapter.CanHandle(taggedOther));
    }

    [Fact]
    public void Normalize_HonorsNativeRecordIdWhenProvided_AndFallsBackToUid()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = new ZeekConnAdapter();

        const string connJson = """
            {"_log_type":"conn","ts":1795946400.0,"uid":"CZeekUid99","id.orig_h":"192.0.2.10","id.orig_p":51000,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","duration":1.5,"conn_state":"SF","history":"ShADadFf"}
            """;

        var withNativeId = archive.Append(connJson, "z1", "b1", "zeek", "6.0", "h", "span-a", nativeRecordId: "shipper-conn-777", archiveTimestampUtc: ArchivedUtc);
        var withoutNativeId = archive.Append(connJson, "z1", "b1", "zeek", "6.0", "h", "span-a", nativeRecordId: "   ", archiveTimestampUtc: ArchivedUtc);

        var evWith = adapter.Normalize(withNativeId, "norm-1", "ep-1", 0, IngestUtc);
        var evWithout = adapter.Normalize(withoutNativeId, "norm-1", "ep-1", 0, IngestUtc);

        ContractValidator.Validate(evWith);
        ContractValidator.Validate(evWithout);

        Assert.Equal("shipper-conn-777", evWith.Identity.SourceRecordId);
        Assert.Equal(CanonicalEvent.BuildRetrySafeEventId(evWith.Source, "shipper-conn-777", EventType.flow_summary), evWith.EventId);
        Assert.Equal("CZeekUid99", evWith.Correlation.NativeFlowId);

        Assert.Equal("CZeekUid99", evWithout.Identity.SourceRecordId);
        Assert.Equal(CanonicalEvent.BuildRetrySafeEventId(evWithout.Source, "CZeekUid99", EventType.flow_summary), evWithout.EventId);
    }
}
