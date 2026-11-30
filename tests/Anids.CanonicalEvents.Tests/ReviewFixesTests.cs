using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Features;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ReviewFixesTests
{
    private static ISensorAdapter[] AllAdapters() =>
    [
        new EarlyFlowSnapshotAdapter(), new ZeekConnAdapter(), new SuricataEveFlowAdapter(),
        new SuricataEveAlertAdapter(), new DnsTransactionAdapter(), new TlsObservationAdapter(),
        new SensorHealthAdapter(), new EndpointTelemetryAdapter()
    ];

    private static NativeArchiveEntry Flow(INativeArchive a, string id, string ip, int port, int seq, long bytes, string time) =>
        a.Append($$"""{"native_flow_id":"{{id}}","event_time":"{{time}}","src_ip":"{{ip}}","src_port":{{port}},"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","packets_seen":5,"l4_payload_bytes_seen":{{bytes}},"snapshot_sequence":{{seq}},"flow_start_time":"{{time}}","last_seen_time":"{{time}}","is_final":false}""",
            "sensor-01", "boot-1", "anids-flow-sensor", "0.1.0", "sha256:abc", "span-a");

    private static CanonicalEvent Normalize(INativeArchive a, NativeArchiveEntry e) =>
        new CanonicalNormalizationPipeline(a, new IdempotentEventStore(), AllAdapters()).ProcessArchiveEntry(e).Event;

    [Fact]
    public void Validator_EnforcesSchemaMajorVersion()
    {
        using var auth = new TestArchiveAuthContext();
        var a = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var ev = Normalize(a, Flow(a, "f1", "192.0.2.10", 50001, 1, 100, "2026-11-24T00:00:01Z"));

        ContractValidator.Validate(ev with { SchemaVersion = "1.7.3" });
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev with { SchemaVersion = "2.0.0" }));
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev with { SchemaVersion = "abc" }));
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev with { SchemaVersion = "" }));
    }

    [Fact]
    public void Replay_QuarantinesBadTimestampAndContinues()
    {
        using var auth = new TestArchiveAuthContext();
        var a = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        a.Append("""{"event_type":"stats","timestamp":"2026-11-24T00:00:03","packets_dropped":1}""", "s1", "e1", "suricata", "8.0", "h", "p1"); // no offset
        a.Append("""{"event_type":"stats","timestamp":"2026-11-24T00:00:04+0000","packets_dropped":1}""", "s1", "e1", "suricata", "8.0", "h", "p1"); // valid EVE format
        var pipeline = new CanonicalNormalizationPipeline(a, new IdempotentEventStore(), AllAdapters());

        var events = pipeline.ReplayArchive();

        Assert.Single(events);
        Assert.Single(pipeline.Quarantine);
        Assert.Equal(nameof(FormatException), pipeline.Quarantine[0].ErrorType);
    }

    [Fact]
    public void Engine_FirstEventHasNoBaselineDelta_AndCumulativeSnapshotsAreNotSummed()
    {
        using var auth = new TestArchiveAuthContext();
        var a = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));

        var ev1 = Normalize(a, Flow(a, "f1", "192.0.2.10", 50001, 1, 1200, "2026-11-24T00:00:01Z"));
        var ev2 = Normalize(a, Flow(a, "f1", "192.0.2.10", 50001, 2, 2000, "2026-11-24T00:00:02Z"));

        var (_, unsup1) = engine.UpdateAndExtract(ev1);
        Assert.Null(unsup1.RawOrBaselineDeltaValues[0]);
        Assert.Equal(MissingReason.not_yet_available, unsup1.ValidityReasons[0]);

        var (sup2, unsup2) = engine.UpdateAndExtract(ev2);
        Assert.Equal(2000.0, sup2.ImputedValues[0]);                 // not 3200
        Assert.Equal(800.0, unsup2.RawOrBaselineDeltaValues[0]);     // 2000 - 1200 (prior baseline)
        Assert.Equal(MissingReason.valid, unsup2.ValidityReasons[0]);
    }

    [Fact]
    public void Engine_EvictsIdleWindowsAndBaselines()
    {
        using var auth = new TestArchiveAuthContext();
        var a = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var engine = new StatefulFeatureEngine(TimeSpan.FromMinutes(1), baselineTtl: TimeSpan.FromMinutes(2));

        engine.UpdateAndExtract(Normalize(a, Flow(a, "fA", "192.0.2.11", 50011, 1, 500, "2026-11-24T00:00:00Z")));
        engine.UpdateAndExtract(Normalize(a, Flow(a, "fB", "192.0.2.12", 50012, 1, 700, "2026-11-24T00:10:00Z")));

        Assert.Equal(1, engine.ActiveEntityCount);
        Assert.Equal(1, engine.BaselineCount);
    }
}