using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class EarlyFlowSnapshotAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry) =>
        string.Equals(entry.SensorProduct, "anids-flow-sensor", StringComparison.OrdinalIgnoreCase);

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

        var nativeFlowId = root.GetProperty("native_flow_id").GetString()!;
        var seq = root.GetProperty("snapshot_sequence").GetInt32();
        var srcIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("src_ip").GetString(), "src_ip");
        var srcPort = JsonHelper.GetOptionalInt(root, "src_port");
        var dstIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("dst_ip").GetString(), "dst_ip");
        var dstPort = JsonHelper.GetOptionalInt(root, "dst_port");
        var proto = root.GetProperty("ip_protocol").GetString()!.ToLowerInvariant();

        var eventTime = JsonHelper.GetRequiredTimestampUtc(root, "event_time");
        var (observedTime, skewAdjusted, skewMs) = ClockSkewNormalizer.ResolveObservedTime(root, entry, eventTime);
        var flowStartTime = JsonHelper.GetRequiredTimestampUtc(root, "flow_start_time");
        var lastSeenTime = JsonHelper.GetRequiredTimestampUtc(root, "last_seen_time");
        var snapshotTime = JsonHelper.GetOptionalTimestampUtc(root, "snapshot_time") ?? eventTime;

        var isFinal = JsonHelper.GetOptionalBool(root, "is_final") ?? false;
        var truncated = JsonHelper.GetOptionalBool(root, "truncated") ?? false;
        var appProtocol = AppProtocolNormalizer.Normalize(JsonHelper.GetOptionalString(root, "app_protocol"));

        var checkpointName = JsonHelper.GetOptionalString(root, "stage") ?? "early_10_packets";
        var flowStage = ParseFlowStage(checkpointName, isFinal);

        var sni = HostnameNormalizer.Normalize(JsonHelper.GetOptionalString(root, "sni"));
        var alpn = JsonHelper.GetOptionalString(root, "alpn");
        var ja4 = JsonHelper.GetOptionalString(root, "ja4");

        var tlsMissingReason = ResolveTlsMissingReason(appProtocol, truncated, isFinal);
        var missingReasons = new Dictionary<string, MissingReason>();
        if (sni is null) missingReasons["sni"] = tlsMissingReason;
        if (alpn is null) missingReasons["alpn"] = tlsMissingReason;
        if (ja4 is null) missingReasons["ja4"] = tlsMissingReason;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = entry.NativeRecordId ?? nativeFlowId;
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.flow_snapshot, seq);

        var initiatorKnown = JsonHelper.GetOptionalBool(root, "initiator_known") ?? true;
        var direction = !initiatorKnown
            ? Direction.unknown
            : Enum.TryParse<Direction>(JsonHelper.GetOptionalString(root, "direction"), true, out var parsedDir)
                ? parsedDir
                : Direction.initiator_to_responder;

        return MissingReasonNormalizer.ApplySchemaDefaults(new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_snapshot,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(nativeFlowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, direction, initiatorKnown,
                new NetworkAccounting(
                    Packets: JsonHelper.GetOptionalLong(root, "packets_seen"),
                    L3Bytes: JsonHelper.GetOptionalLong(root, "l3_bytes_seen"),
                    L4PayloadBytes: JsonHelper.GetOptionalLong(root, "l4_payload_bytes_seen"),
                    WireBytes: JsonHelper.GetOptionalLong(root, "wire_bytes_seen"),
                    OrigPackets: JsonHelper.GetOptionalLong(root, "orig_packets_seen"),
                    RespPackets: JsonHelper.GetOptionalLong(root, "resp_packets_seen"),
                    OrigL3Bytes: JsonHelper.GetOptionalLong(root, "orig_l3_bytes_seen"),
                    RespL3Bytes: JsonHelper.GetOptionalLong(root, "resp_l3_bytes_seen"),
                    OrigL4PayloadBytes: JsonHelper.GetOptionalLong(root, "orig_l4_payload_bytes_seen"),
                    RespL4PayloadBytes: JsonHelper.GetOptionalLong(root, "resp_l4_payload_bytes_seen"),
                    OrigWireBytes: JsonHelper.GetOptionalLong(root, "orig_wire_bytes_seen"),
                    RespWireBytes: JsonHelper.GetOptionalLong(root, "resp_wire_bytes_seen"))),
            new FlowSnapshotPayload(flowStage, checkpointName, seq, flowStartTime, lastSeenTime, snapshotTime, isFinal, appProtocol, sni, alpn, ja4),
            new ObservationQuality(JsonHelper.GetOptionalBool(root, "capture_degraded") ?? false, truncated, JsonHelper.GetOptionalLong(root, "missed_bytes"), JsonHelper.GetOptionalString(root, "sensor_health_epoch"), missingReasons, skewAdjusted, skewMs),
            entry.RawRecordRef,
            entry.RawRecordHash
        ));
    }

    private static FlowStage ParseFlowStage(string checkpointName, bool isFinal) =>
        (isFinal || checkpointName.Contains("final", StringComparison.OrdinalIgnoreCase)) ? FlowStage.final :
        checkpointName.Contains("active", StringComparison.OrdinalIgnoreCase) ? FlowStage.active :
        FlowStage.early;

    private static MissingReason ResolveTlsMissingReason(string? appProtocol, bool truncated, bool isFinal)
    {
        if (truncated) return MissingReason.truncated;
        var isTlsCapable = appProtocol is null ||
            appProtocol.Equals("tls", StringComparison.OrdinalIgnoreCase) ||
            appProtocol.Equals("ssl", StringComparison.OrdinalIgnoreCase) ||
            appProtocol.Equals("https", StringComparison.OrdinalIgnoreCase) ||
            appProtocol.Equals("quic", StringComparison.OrdinalIgnoreCase);
        if (!isTlsCapable) return MissingReason.not_applicable;
        return isFinal ? MissingReason.not_observed : MissingReason.not_yet_available;
    }
}