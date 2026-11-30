using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class EventCorrelatorTests
{
    private static CanonicalEvent MakeEvent(
        string id,
        string? communityId,
        ushort seed,
        string domain,
        string proto,
        DateTimeOffset eventTime)
    {
        var source = new SourceProvenance("sensor-1", "boot-1", "zeek", "6.0", "sha256:cfg", domain);
        return new CanonicalEvent(
            SchemaName: ContractVersions.CanonicalSchemaName,
            SchemaVersion: ContractVersions.CanonicalSchemaVersion,
            EventType: EventType.flow_summary,
            EventId: CanonicalEvent.BuildRetrySafeEventId(source, id, EventType.flow_summary),
            Identity: new EventIdentity("norm-1", "epoch-1", id),
            Source: source,
            Time: new EventTimestamps(eventTime, eventTime, eventTime),
            Correlation: new CorrelationMetadata(id, communityId, seed, domain),
            Network: new NetworkContext(proto, "192.0.2.10", 50000, "198.51.100.20", 443, Direction.initiator_to_responder, true, new NetworkAccounting(5, 540, 500, null)),
            Payload: new FlowSummaryPayload(FlowStage.final, 1.0, "SF", "ShADadFf", true, "tls", eventTime.AddSeconds(-1), eventTime),
            Quality: new ObservationQuality(false, false, 0, null, new Dictionary<string, MissingReason>()),
            RawRecordRef: $"archive://sensor-1/2026/11/30/{id}",
            RawRecordHash: "sha256:raw");
    }

    [Fact]
    public void GroupBySafeCorrelationKey_GroupsWithinWindow_AndSplitsAcrossTimeGap()
    {
        var t0 = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var events = new[]
        {
            MakeEvent("e1", "1:cid-A", 0, "span-a", "TCP", t0),
            MakeEvent("e2", "1:cid-A", 0, "span-a", "tcp", t0.AddSeconds(20)),
            MakeEvent("e3", "1:cid-A", 0, "span-a", "tcp", t0.AddMinutes(5))
        };

        var groups = EventCorrelator.GroupBySafeCorrelationKey(events, TimeSpan.FromSeconds(60));

        Assert.Equal(2, groups.Count);
        Assert.Equal(2, groups["1:cid-A|seed-0|span-a|tcp|win-0"].Count);
        Assert.Single(groups["1:cid-A|seed-0|span-a|tcp|win-1"]);
    }

    [Fact]
    public void GroupBySafeCorrelationKey_SeparatesSeedDomainProtocol_AndUncorrelatedEvents()
    {
        var t0 = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var events = new[]
        {
            MakeEvent("s0", "1:cid-A", 0, "span-a", "tcp", t0),
            MakeEvent("s1", "1:cid-A", 1, "span-a", "tcp", t0.AddSeconds(1)),
            MakeEvent("d2", "1:cid-A", 0, "span-b", "tcp", t0.AddSeconds(2)),
            MakeEvent("p2", "1:cid-A", 0, "span-a", "udp", t0.AddSeconds(3)),
            MakeEvent("u1", null, 0, "span-a", "tcp", t0.AddSeconds(4)),
            MakeEvent("u2", null, 0, "span-a", "tcp", t0.AddSeconds(5))
        };

        var groups = EventCorrelator.GroupBySafeCorrelationKey(events, TimeSpan.FromSeconds(60));

        Assert.Equal(6, groups.Count);
        Assert.All(groups.Values, g => Assert.Single(g));
    }
}
