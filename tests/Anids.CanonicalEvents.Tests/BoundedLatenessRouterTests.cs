using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Streaming;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class BoundedLatenessRouterTests
{
    private static CanonicalEvent MakeEvent(string id, DateTimeOffset eventTime)
    {
        var source = new SourceProvenance("s1", "e1", "suricata", "7.0", "sha256:1", "p1");
        return new CanonicalEvent(
            SchemaName: ContractVersions.CanonicalSchemaName,
            SchemaVersion: ContractVersions.CanonicalSchemaVersion,
            EventType: EventType.sensor_health,
            EventId: CanonicalEvent.BuildRetrySafeEventId(source, id, EventType.sensor_health),
            Identity: new EventIdentity("norm", "ne1", id),
            Source: source,
            Time: new EventTimestamps(eventTime, eventTime, eventTime),
            Correlation: new CorrelationMetadata(null, null, 0, "dom-1"),
            Network: new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            Payload: new SensorHealthPayload("healthy", 0, 0, null, null),
            Quality: new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>()),
            RawRecordRef: $"archive://s1/2026/01/01/{id}",
            RawRecordHash: "sha256:raw");
    }

    [Fact]
    public void Evaluate_NearDateTimeOffsetMinValue_DoesNotThrowOverflow()
    {
        var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30));
        var t1 = DateTimeOffset.MinValue.AddSeconds(2);
        var t2 = DateTimeOffset.MinValue.AddSeconds(1);

        var d1 = router.Evaluate(MakeEvent("e1", t1));
        var d2 = router.Evaluate(MakeEvent("e2", t2));

        Assert.Equal(LatenessDisposition.OnTime, d1.Disposition);
        Assert.Equal(DateTimeOffset.MinValue, d1.CurrentWatermarkUtc);
        Assert.Equal(LatenessDisposition.OnTime, d2.Disposition);
        Assert.Equal(DateTimeOffset.MinValue, d2.CurrentWatermarkUtc);
    }

    [Fact]
    public void Evaluate_CapsLateEventStream_AndTracksDroppedCount()
    {
        var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5), maxLateEvents: 3);
        var baseTime = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

        Assert.Equal(LatenessDisposition.OnTime, router.Evaluate(MakeEvent("head", baseTime)).Disposition);

        for (var i = 1; i <= 5; i++)
        {
            var late = MakeEvent($"late-{i}", baseTime.AddMinutes(-5).AddSeconds(i));
            Assert.Equal(LatenessDisposition.TooLateRouted, router.Evaluate(late).Disposition);
        }

        Assert.Equal(5, router.TooLateCount);
        Assert.Equal(2, router.DroppedLateCount);
        var snapshot = router.LateEventStream;
        Assert.Equal(3, snapshot.Count);
        Assert.Equal(["late-3", "late-4", "late-5"], snapshot.Select(e => e.Identity.SourceRecordId).ToArray());

        // Zero capacity still accounts for TooLateCount and DroppedLateCount without buffering.
        var zeroCap = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5), maxLateEvents: 0);
        zeroCap.Evaluate(MakeEvent("head", baseTime));
        zeroCap.Evaluate(MakeEvent("late-0", baseTime.AddMinutes(-5)));
        Assert.Equal(1, zeroCap.TooLateCount);
        Assert.Equal(1, zeroCap.DroppedLateCount);
        Assert.Empty(zeroCap.LateEventStream);
    }

    [Fact]
    public async Task Evaluate_IsThreadSafeUnderConcurrentWritersAndReaders()
    {
        var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10), maxLateEvents: 50);
        var baseTime = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

        const int workers = 8;
        const int eventsPerWorker = 200;

        var tasks = Enumerable.Range(0, workers).Select(w => Task.Run(() =>
        {
            for (var i = 0; i < eventsPerWorker; i++)
            {
                var offsetSec = (i % 4 == 0) ? -120 : i;
                router.Evaluate(MakeEvent($"w{w}-e{i}", baseTime.AddSeconds(offsetSec)));
                if (i % 25 == 0)
                {
                    _ = router.LateEventStream.Count;
                    _ = router.CurrentWatermarkUtc;
                }
            }
        })).ToArray();

        await Task.WhenAll(tasks);

        Assert.Equal(workers * eventsPerWorker, router.OnTimeCount + router.AllowedLateCount + router.TooLateCount);
        Assert.True(router.LateEventStream.Count <= router.MaxLateEvents);
        Assert.Equal(router.TooLateCount, router.LateEventStream.Count + router.DroppedLateCount);
    }
}
