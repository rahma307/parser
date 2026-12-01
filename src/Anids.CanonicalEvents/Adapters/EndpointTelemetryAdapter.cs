using System.Globalization;
using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class EndpointTelemetryAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry) =>
        string.Equals(entry.SensorProduct, "endpoint-agent", StringComparison.OrdinalIgnoreCase);

    public bool CanHandle(NativeArchiveEntry entry, JsonElement parsedRoot) =>
        CanHandle(entry);

    public CanonicalEvent Normalize(
        NativeArchiveEntry entry,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc)
    {
        using var doc = entry.ParsePayload();
        return Normalize(entry, doc.RootElement, producerId, producerEpoch, communityIdSeed, ingestTimeUtc);
    }

    public CanonicalEvent Normalize(
        NativeArchiveEntry entry,
        JsonElement root,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc)
    {

        var eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
        var (observedTime, skewAdjusted, skewMs) = ClockSkewNormalizer.ResolveObservedTime(root, entry, eventTime);

        var rawHostId = JsonHelper.GetOptionalString(root, "host_id");
        if (string.IsNullOrWhiteSpace(rawHostId))
            throw new FormatException("Endpoint telemetry record is missing a non-empty 'host_id'.");

        var hostId = rawHostId.Trim();
        var pid = root.GetProperty("pid").GetInt32();
        var procName = root.GetProperty("process_name").GetString()!;
        var srcIp = IpAddressNormalizer.NormalizeOptionalOrThrow(JsonHelper.GetOptionalString(root, "src_ip"), "src_ip");
        var srcPort = JsonHelper.GetOptionalInt(root, "src_port");
        var dstIp = IpAddressNormalizer.NormalizeOptionalOrThrow(JsonHelper.GetOptionalString(root, "dst_ip"), "dst_ip");
        var dstPort = JsonHelper.GetOptionalInt(root, "dst_port");
        var proto = (JsonHelper.GetOptionalString(root, "ip_protocol") ?? "tcp").ToLowerInvariant();
        var action = JsonHelper.GetOptionalString(root, "socket_action") ?? "connect";

        var (direction, initiatorKnown) = action.ToLowerInvariant() switch
        {
            "connect" => (Direction.initiator_to_responder, true),
            "accept" => (Direction.responder_to_initiator, true),
            _ => (Direction.unknown, false)
        };

        var observationPoint = $"host:{hostId}";
        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, observationPoint);

        // Uses 100ns UtcTicks plus socket tuple discriminators (action, proto, canonical endpoints)
        // so concurrent socket events from the same process in the same millisecond/tick stay distinct
        // while preserving whitespace-independent conflict detection.
        var sourceRecordId = !string.IsNullOrWhiteSpace(entry.NativeRecordId)
            ? entry.NativeRecordId
            : $"{hostId}:pid-{pid}:{action.ToLowerInvariant()}:{proto}:{srcIp ?? "-"}:{srcPort?.ToString(CultureInfo.InvariantCulture) ?? "-"}:{dstIp ?? "-"}:{dstPort?.ToString(CultureInfo.InvariantCulture) ?? "-"}:{eventTime.UtcTicks}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.endpoint_socket);

        return MissingReasonNormalizer.ApplySchemaDefaults(new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.endpoint_socket,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime(), entry.ArchivedAtUtc.ToUniversalTime()),
            new CorrelationMetadata(null, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, observationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, direction, initiatorKnown, new NetworkAccounting(null, null, null, null)),
            new EndpointSocketPayload(hostId, pid, procName, JsonHelper.GetOptionalString(root, "process_path"), JsonHelper.GetOptionalString(root, "user_name"), action),
            new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>
            {
                ["packets"] = MissingReason.not_applicable,
                ["l4_payload_bytes"] = MissingReason.not_applicable
            }, skewAdjusted, skewMs),
            entry.RawRecordRef,
            entry.RawRecordHash
        ));
    }
}