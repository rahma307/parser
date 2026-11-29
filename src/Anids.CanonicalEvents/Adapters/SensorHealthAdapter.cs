using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class SensorHealthAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry)
    {
        using var doc = entry.ParsePayload();
        var root = doc.RootElement;
        return string.Equals(JsonHelper.GetOptionalString(root, "event_type"), "stats", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(JsonHelper.GetOptionalString(root, "_log_type"), "stats", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(entry.SensorProduct, "anids-shipper", StringComparison.OrdinalIgnoreCase);
    }

    public CanonicalEvent Normalize(
        NativeArchiveEntry entry,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc)
    {
        using var doc = entry.ParsePayload();
        var root = doc.RootElement;

        var eventTime = JsonHelper.GetOptionalTimestampUtc(root, "timestamp")
            ?? JsonHelper.GetRequiredTimestampUtc(root, "ts");
        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

        long? pktsDropped = JsonHelper.GetOptionalLong(root, "packets_dropped") ?? JsonHelper.GetOptionalLong(root, "pkt_drops");
        long? capDrops = JsonHelper.GetOptionalLong(root, "capture_drops");
        var queueDepth = JsonHelper.GetOptionalDouble(root, "queue_depth");
        var healthEpoch = JsonHelper.GetOptionalString(root, "sensor_health_epoch") ?? $"health-{eventTime.ToUnixTimeSeconds()}";

        var degraded = (pktsDropped > 0) || (capDrops > 0);
        var state = degraded ? "degraded" : (pktsDropped is null && capDrops is null ? "unknown" : "healthy");

        var missingReasons = new Dictionary<string, MissingReason>
        {
            ["packets"] = MissingReason.not_applicable,
            ["l4_payload_bytes"] = MissingReason.not_applicable
        };
        if (!pktsDropped.HasValue) missingReasons["packets_dropped"] = MissingReason.not_observed;
        if (!capDrops.HasValue) missingReasons["capture_drops"] = MissingReason.not_observed;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = entry.NativeRecordId ?? $"{entry.SensorId}:health:{eventTime.ToUnixTimeMilliseconds()}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.sensor_health);

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.sensor_health,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(null, null, communityIdSeed, entry.ObservationPoint),
            new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            new SensorHealthPayload(state, pktsDropped, capDrops, queueDepth, healthEpoch),
            new ObservationQuality(degraded, false, null, healthEpoch, missingReasons),
            entry.RawRecordRef,
            entry.RawRecordHash
        );
    }
}