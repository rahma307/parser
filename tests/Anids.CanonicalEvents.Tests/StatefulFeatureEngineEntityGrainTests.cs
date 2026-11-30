using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Features;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class StatefulFeatureEngineEntityGrainTests
{
    private static CanonicalEvent MakeFlow(
        string flowId,
        string? communityId,
        string srcIp,
        string dstIp,
        int srcPort,
        long bytes,
        DateTimeOffset ts)
    {
        var source = new SourceProvenance("sensor-1", "boot-1", "zeek", "6.0", "sha256:cfg", "span-a");
        return new CanonicalEvent(
            SchemaName: ContractVersions.CanonicalSchemaName,
            SchemaVersion: ContractVersions.CanonicalSchemaVersion,
            EventType: EventType.flow_summary,
            EventId: CanonicalEvent.BuildRetrySafeEventId(source, flowId, EventType.flow_summary),
            Identity: new EventIdentity("norm-1", "epoch-1", flowId),
            Source: source,
            Time: new EventTimestamps(ts, ts, ts),
            Correlation: new CorrelationMetadata(flowId, communityId, 0, "dom-1"),
            Network: new NetworkContext("tcp", srcIp, srcPort, dstIp, 443, Direction.initiator_to_responder, true, new NetworkAccounting(5, bytes + 40, bytes, null)),
            Payload: new FlowSummaryPayload(FlowStage.final, 1.0, "SF", "ShADadFf", true, "tls", ts.AddSeconds(-1), ts),
            Quality: new ObservationQuality(false, false, 0, null, new Dictionary<string, MissingReason>()),
            RawRecordRef: $"archive://sensor-1/2026/11/30/{flowId}",
            RawRecordHash: "sha256:raw");
    }

    [Fact]
    public void HostGrain_AggregatesMultipleFlowsFromSameHost_AndBuildsHostBaseline()
    {
        var engine = new StatefulFeatureEngine(new StatefulFeatureEngineOptions
        {
            EntityGrain = FeatureEntityGrain.Host,
            WindowSize = TimeSpan.FromMinutes(5)
        });

        var t0 = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        var f1 = MakeFlow("f1", "1:cid-flow-1", "192.0.2.10", "198.51.100.20", 50001, 1000, t0);
        var f2 = MakeFlow("f2", "1:cid-flow-2", "192.0.2.10", "198.51.100.30", 50002, 2500, t0.AddSeconds(10));

        var (sup1, unsup1) = engine.UpdateAndExtract(f1);
        var (sup2, unsup2) = engine.UpdateAndExtract(f2);

        Assert.Equal("host:192.0.2.10|dom-1", sup1.EntityKey);
        Assert.Equal("host:192.0.2.10|dom-1", sup2.EntityKey);
        Assert.Equal(1, engine.ActiveEntityCount);
        Assert.Equal(1, engine.BaselineCount);

        // First observation has no prior baseline; second aggregates both distinct flows (1000 + 2500 = 3500) and compares against host baseline (1000).
        Assert.Equal(MissingReason.not_yet_available, unsup1.ValidityReasons[0]);
        Assert.Equal(3500.0, sup2.ImputedValues[0]);
        Assert.Equal(MissingReason.valid, unsup2.ValidityReasons[0]);
        Assert.Equal(2500.0, unsup2.RawOrBaselineDeltaValues[0]);
    }

    [Fact]
    public void FlowGrain_IsolatesDistinctFlows_AndNeverFallsBackToHostIp()
    {
        var engine = new StatefulFeatureEngine(new StatefulFeatureEngineOptions
        {
            EntityGrain = FeatureEntityGrain.Flow,
            WindowSize = TimeSpan.FromMinutes(5)
        });

        var t0 = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        var f1 = MakeFlow("f1", "1:cid-flow-1", "192.0.2.10", "198.51.100.20", 50001, 1000, t0);
        var f2 = MakeFlow("f2", "1:cid-flow-2", "192.0.2.10", "198.51.100.20", 50002, 2500, t0.AddSeconds(5));
        var noCid = MakeFlow("f3", null, "192.0.2.10", "198.51.100.20", 50003, 700, t0.AddSeconds(6));

        var (sup1, _) = engine.UpdateAndExtract(f1);
        var (sup2, unsup2) = engine.UpdateAndExtract(f2);
        var (sup3, _) = engine.UpdateAndExtract(noCid);

        Assert.StartsWith("flow:1:cid-flow-1|", sup1.EntityKey, StringComparison.Ordinal);
        Assert.StartsWith("flow:1:cid-flow-2|", sup2.EntityKey, StringComparison.Ordinal);
        Assert.StartsWith("flow-native:sensor-1|boot-1|f3|", sup3.EntityKey, StringComparison.Ordinal);
        Assert.Equal(3, engine.ActiveEntityCount);
        Assert.Equal(2500.0, sup2.ImputedValues[0]);
        Assert.Equal(MissingReason.not_yet_available, unsup2.ValidityReasons[0]);
    }

    [Fact]
    public void HostPairGrain_CanonicalizesDirectionBetweenTwoHosts()
    {
        var engine = new StatefulFeatureEngine(new StatefulFeatureEngineOptions
        {
            EntityGrain = FeatureEntityGrain.HostPair,
            WindowSize = TimeSpan.FromMinutes(5)
        });

        var t0 = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);
        var ab = MakeFlow("f1", "1:cid-1", "192.0.2.10", "198.51.100.20", 50001, 1000, t0);
        var ba = MakeFlow("f2", "1:cid-2", "198.51.100.20", "192.0.2.10", 50002, 1500, t0.AddSeconds(5));

        var (sup1, _) = engine.UpdateAndExtract(ab);
        var (sup2, _) = engine.UpdateAndExtract(ba);

        Assert.Equal("pair:192.0.2.10<->198.51.100.20|dom-1", sup1.EntityKey);
        Assert.Equal(sup1.EntityKey, sup2.EntityKey);
        Assert.Equal(1, engine.ActiveEntityCount);
        Assert.Equal(2500.0, sup2.ImputedValues[0]);
    }
}
