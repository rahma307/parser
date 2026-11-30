using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Features;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class StatefulFeatureEngineBaselineAndSkewTests
{
    private static CanonicalEvent MakeFlowEvent(
        string flowId,
        string communityId,
        string srcIp,
        long bytes,
        DateTimeOffset eventTime,
        DateTimeOffset ingestTime)
    {
        var source = new SourceProvenance("sensor-1", "boot-1", "zeek", "6.0", "sha256:cfg", "span-a");
        return new CanonicalEvent(
            SchemaName: ContractVersions.CanonicalSchemaName,
            SchemaVersion: ContractVersions.CanonicalSchemaVersion,
            EventType: EventType.flow_summary,
            EventId: CanonicalEvent.BuildRetrySafeEventId(source, flowId, EventType.flow_summary),
            Identity: new EventIdentity("norm-1", "epoch-1", flowId),
            Source: source,
            Time: new EventTimestamps(eventTime, eventTime, ingestTime),
            Correlation: new CorrelationMetadata(flowId, communityId, 0, "dom-1"),
            Network: new NetworkContext("tcp", srcIp, 50000, "198.51.100.20", 443, Direction.initiator_to_responder, true, new NetworkAccounting(10, bytes + 40, bytes, null)),
            Payload: new FlowSummaryPayload(FlowStage.final, 1.0, "SF", "ShADadFf", true, "tls", eventTime.AddSeconds(-1), eventTime),
            Quality: new ObservationQuality(false, false, 0, null, new Dictionary<string, MissingReason>()),
            RawRecordRef: $"archive://sensor-1/2026/11/30/{flowId}",
            RawRecordHash: "sha256:raw");
    }

    [Fact]
    public void EwmaBaseline_DecaysByHalfLife_InsteadOfFreezingAtCumulativeAverage()
    {
        var engine = new StatefulFeatureEngine(new StatefulFeatureEngineOptions
        {
            WindowSize = TimeSpan.FromMinutes(1),
            BaselineTtl = TimeSpan.FromHours(2),
            BaselineHalfLife = TimeSpan.FromMinutes(10)
        });

        var t0 = new DateTimeOffset(2026, 11, 30, 10, 0, 0, TimeSpan.Zero);

        // Establish a 1000-byte baseline across 50 historical samples spaced by 2 minutes (each in its own window).
        string entityKey = string.Empty;
        for (var i = 0; i < 50; i++)
        {
            var ts = t0.AddMinutes(i * 2);
            var ev = MakeFlowEvent($"f-{i}", "1:cid-ewma", "192.0.2.10", 1000, ts, ts);
            entityKey = engine.UpdateAndExtract(ev).Supervised.EntityKey;
        }

        Assert.True(engine.TryGetEntityBaselineMeanBytes(entityKey, out var baselineBeforeShift));
        Assert.InRange(baselineBeforeShift, 999.9, 1000.1);

        // One exact half-life (10 minutes) after the last sample, traffic shifts to 3000 bytes.
        var lastTs = t0.AddMinutes(49 * 2);
        var shiftTs = lastTs.AddMinutes(10);
        var shiftEv = MakeFlowEvent("f-shift", "1:cid-ewma", "192.0.2.10", 3000, shiftTs, shiftTs);
        var (_, unsup) = engine.UpdateAndExtract(shiftEv);

        // Prior delta still reflects deviation from the pre-shift baseline (3000 - 1000 = 2000).
        Assert.NotNull(unsup.RawOrBaselineDeltaValues[0]);
        Assert.InRange(unsup.RawOrBaselineDeltaValues[0]!.Value, 1999.9, 2000.1);

        // Post-update EWMA baseline after 1 half-life must be halfway between 1000 and 3000 (= 2000).
        Assert.True(engine.TryGetEntityBaselineMeanBytes(entityKey, out var baselineAfterShift));
        Assert.InRange(baselineAfterShift, 1999.0, 2001.0);
        Assert.False(engine.TryGetEntityBaselineMeanBytes("host:nonexistent|dom-1", out _));
    }

    [Fact]
    public void FutureClockSkewEvent_DoesNotEvictHealthyWindowsOrBaselines()
    {
        var engine = new StatefulFeatureEngine(new StatefulFeatureEngineOptions
        {
            WindowSize = TimeSpan.FromMinutes(5),
            BaselineTtl = TimeSpan.FromMinutes(10),
            MaxFutureClockSkew = TimeSpan.FromMinutes(2)
        });

        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

        // Healthy entity A.
        engine.UpdateAndExtract(MakeFlowEvent("a-1", "1:cid-a", "192.0.2.11", 1000, now, now));
        Assert.Equal(1, engine.ActiveEntityCount);
        Assert.Equal(1, engine.BaselineCount);

        // Misconfigured sensor emits entity B with EventTime 5 hours in the future relative to IngestTime.
        var rogueIngest = now.AddSeconds(10);
        var rogueEventTime = now.AddHours(5);
        engine.UpdateAndExtract(MakeFlowEvent("b-rogue", "1:cid-b", "192.0.2.99", 500, rogueEventTime, rogueIngest));

        // Healthy entity A's window and baseline must NOT be wiped out by B's future clock skew.
        Assert.Equal(2, engine.ActiveEntityCount);
        Assert.Equal(2, engine.BaselineCount);

        // Follow-up event for A still has its prior baseline intact.
        var (_, unsupA2) = engine.UpdateAndExtract(MakeFlowEvent("a-2", "1:cid-a", "192.0.2.11", 1500, now.AddSeconds(20), now.AddSeconds(20)));
        Assert.Equal(MissingReason.valid, unsupA2.ValidityReasons[0]);
        Assert.NotNull(unsupA2.RawOrBaselineDeltaValues[0]);
    }
}
