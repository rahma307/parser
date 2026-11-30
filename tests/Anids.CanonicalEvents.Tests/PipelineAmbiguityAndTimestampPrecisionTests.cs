using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class PipelineAmbiguityAndTimestampPrecisionTests
{
    private sealed class AlwaysMatchStubAdapter : ISensorAdapter
    {
        public string SensorProduct => "stub";
        public bool CanHandle(NativeArchiveEntry entry) => true;

        public CanonicalEvent Normalize(
            NativeArchiveEntry entry,
            string producerId,
            string producerEpoch,
            ushort communityIdSeed,
            DateTimeOffset ingestTimeUtc) =>
            throw new NotImplementedException();
    }

    [Fact]
    public void Pipeline_RejectsAndQuarantinesAmbiguousMultiAdapterMatches()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = archive.Append(
            """{"uid":"C1","ts":1795478401.5,"id.orig_h":"10.0.0.1","id.orig_p":12345,"id.resp_h":"10.0.0.2","id.resp_p":443,"proto":"tcp","conn_state":"SF","orig_bytes":100,"resp_bytes":200}""",
            "zeek-01", "boot-1", "zeek", "6.0", "sha256:cfg", "span-a");

        var pipeline = new CanonicalNormalizationPipeline(
            archive,
            new IdempotentEventStore(),
            [new ZeekConnAdapter(), new AlwaysMatchStubAdapter()]);

        var ex = Assert.Throws<InvalidOperationException>(() => pipeline.ProcessArchiveEntry(entry));
        Assert.Contains("Ambiguous adapter match", ex.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(ZeekConnAdapter), ex.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(AlwaysMatchStubAdapter), ex.Message, StringComparison.Ordinal);

        Assert.False(pipeline.TryProcessArchiveEntry(entry, out _));
        Assert.Single(pipeline.Quarantine);
        Assert.Equal(nameof(InvalidOperationException), pipeline.Quarantine[0].ErrorType);
    }

    [Fact]
    public void ZeekEpochTimestamp_UsesDecimalPrecision_WithoutDoubleRoundingDrift()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        // 1795478401.1234567 * 1e7 = 17954784011234567 > 2^53 (9.007e15), so IEEE-754 double loses tick precision.
        var entry = archive.Append(
            """{"_log_type":"dns","ts":1795478401.1234567,"uid":"u-prec","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"example.com","qtype_name":"A","rcode_name":"NOERROR","trans_id":9}""",
            "zeek-01", "boot-1", "zeek", "6.0", "sha256:cfg", "span-a");

        var pipeline = new CanonicalNormalizationPipeline(
            archive,
            new IdempotentEventStore(),
            [new DnsTransactionAdapter()]);

        var (_, ev) = pipeline.ProcessArchiveEntry(entry);
        var expectedTicks = DateTimeOffset.UnixEpoch.UtcTicks + 17_954_784_011_234_567L;
        Assert.Equal(expectedTicks, ev.Time.EventTime.ToUniversalTime().UtcTicks);
    }
}
