using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ContractValidatorTests
{
    private static CanonicalEvent BuildValidFlowSummary()
    {
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        var t1 = DateTimeOffset.Parse("2026-11-29T10:00:10Z");
        var source = new SourceProvenance("zeek-01", "boot-1", "zeek", "6.0.0", "sha256:cfg", "span-a");
        const string sourceRecordId = "C12345";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.flow_summary);

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_summary,
            eventId,
            new EventIdentity("norm-1", "ep-1", sourceRecordId),
            source,
            new EventTimestamps(t1, t1.AddSeconds(1), t1.AddSeconds(2)),
            new CorrelationMetadata("C12345", "1:abc", 0, "span-a"),
            new NetworkContext("tcp", "192.0.2.10", 51432, "198.51.100.20", 443, Direction.initiator_to_responder, true,
                new NetworkAccounting(10, 1500, 1200, null)),
            new FlowSummaryPayload(FlowStage.final, 10.0, "SF", "ShADadFf", true, "tls", t0, t1),
            new ObservationQuality(false, false, 0, null, new Dictionary<string, MissingReason>()),
            "archive://zeek-01/2026/11/29/record-000001",
            "sha256:abcdef0123456789"
        );
    }

    [Fact]
    public void Validate_RejectsNullEventAndNullPayload_WithContractValidationException()
    {
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(null!));

        var ev = BuildValidFlowSummary() with { Payload = null! };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev));
    }

    [Fact]
    public void Validate_RejectsEventIdNotMatchingRebuiltIdentity()
    {
        var ev = BuildValidFlowSummary() with { EventId = "forged:event:id" };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev));
    }

    [Fact]
    public void Validate_RejectsOutOfRangePorts()
    {
        var ev = BuildValidFlowSummary();
        Assert.Throws<ContractValidationException>(() =>
            ContractValidator.Validate(ev with { Network = ev.Network with { SrcPort = -1 } }));
        Assert.Throws<ContractValidationException>(() =>
            ContractValidator.Validate(ev with { Network = ev.Network with { DstPort = 65536 } }));
    }

    [Fact]
    public void Validate_RejectsInconsistentStageAndIsFinal()
    {
        var ev = BuildValidFlowSummary();
        var summary = (FlowSummaryPayload)ev.Payload;

        Assert.Throws<ContractValidationException>(() =>
            ContractValidator.Validate(ev with { Payload = summary with { Stage = FlowStage.final, IsFinal = false } }));
        Assert.Throws<ContractValidationException>(() =>
            ContractValidator.Validate(ev with { Payload = summary with { Stage = FlowStage.active, IsFinal = true } }));

        // Snapshot Stage/IsFinal mismatch
        var t0 = DateTimeOffset.Parse("2026-11-29T10:00:00Z");
        var snapId = CanonicalEvent.BuildRetrySafeEventId(ev.Source, "snap-1", EventType.flow_snapshot, 1);
        var snapEv = ev with
        {
            EventType = EventType.flow_snapshot,
            EventId = snapId,
            Identity = ev.Identity with { SourceRecordId = "snap-1" },
            Payload = new FlowSnapshotPayload(FlowStage.early, "early", 1, t0, t0, t0, true, "tls", null, null, null)
        };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(snapEv));
    }

    [Fact]
    public void Validate_RejectsObservedTimeEarlierThanEventTime()
    {
        var ev = BuildValidFlowSummary();
        var badTime = ev.Time with { ObservedTime = ev.Time.EventTime.AddMilliseconds(-1) };
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev with { Time = badTime }));
    }

    [Fact]
    public void Validate_UsesInvariantCultureForSchemaVersion_AndRejectsSignedOrPaddedParts()
    {
        var ev = BuildValidFlowSummary();
        ContractValidator.Validate(ev);
        ContractValidator.Validate(ev with { SchemaVersion = "1.0.0" });

        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev with { SchemaVersion = "+1.0.0" }));
        Assert.Throws<ContractValidationException>(() => ContractValidator.Validate(ev with { SchemaVersion = "1. 0.0" }));
    }
}
