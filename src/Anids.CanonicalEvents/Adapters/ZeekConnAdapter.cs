using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class ZeekConnAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry)
    {
        if (!string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
            return false;

        using var doc = entry.ParsePayload();
        return CanHandle(entry, doc.RootElement);
    }

    public bool CanHandle(NativeArchiveEntry entry, System.Text.Json.JsonElement root)
    {
        if (!string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
            return false;

        var logType = JsonHelper.GetOptionalString(root, "_log_type");
        if (logType is not null)
            return string.Equals(logType, "conn", StringComparison.OrdinalIgnoreCase);

        if (root.TryGetProperty("query", out _) ||
            root.TryGetProperty("trans_id", out _) ||
            root.TryGetProperty("qtype_name", out _) ||
            root.TryGetProperty("rcode_name", out _) ||
            root.TryGetProperty("server_name", out _) ||
            root.TryGetProperty("ssl_history", out _) ||
            root.TryGetProperty("cipher", out _) ||
            root.TryGetProperty("established", out _) ||
            root.TryGetProperty("next_protocol", out _) ||
            root.TryGetProperty("pkts_proc", out _) ||
            root.TryGetProperty("pkts_dropped", out _) ||
            root.TryGetProperty("pkts_link", out _) ||
            root.TryGetProperty("pkt_lag", out _) ||
            root.TryGetProperty("bytes_recv", out _))
        {
            return false;
        }

        if (!root.TryGetProperty("uid", out _))
            return false;

        return root.TryGetProperty("conn_state", out _) ||
               root.TryGetProperty("history", out _) ||
               root.TryGetProperty("orig_bytes", out _) ||
               root.TryGetProperty("orig_pkts", out _) ||
               root.TryGetProperty("orig_ip_bytes", out _);
    }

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
        System.Text.Json.JsonElement root,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc)
    {

        var uid = root.GetProperty("uid").GetString()!;
        var srcIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("id.orig_h").GetString(), "id.orig_h");
        var srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
        var dstIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("id.resp_h").GetString(), "id.resp_h");
        var dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

        var flowStartTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
        var durationSeconds = ReadStrictOptionalNonNegativeDouble(root, "duration");
        DateTimeOffset? flowEndTime = durationSeconds.HasValue
            ? SafeAddSeconds(flowStartTime, durationSeconds.Value)
            : null;
        var eventTime = flowEndTime ?? flowStartTime;
        var (observedTime, skewAdjusted, skewMs) = ClockSkewNormalizer.ResolveObservedTime(root, entry, eventTime);

        var origBytes = JsonHelper.GetOptionalLong(root, "orig_bytes");
        var respBytes = JsonHelper.GetOptionalLong(root, "resp_bytes");
        long? totalL4Bytes = (origBytes.HasValue && respBytes.HasValue) ? origBytes.Value + respBytes.Value : null;

        var origIpBytes = JsonHelper.GetOptionalLong(root, "orig_ip_bytes");
        var respIpBytes = JsonHelper.GetOptionalLong(root, "resp_ip_bytes");
        long? totalL3Bytes = (origIpBytes.HasValue && respIpBytes.HasValue) ? origIpBytes.Value + respIpBytes.Value : null;

        var origPkts = JsonHelper.GetOptionalLong(root, "orig_pkts");
        var respPkts = JsonHelper.GetOptionalLong(root, "resp_pkts");
        long? totalPkts = (origPkts.HasValue && respPkts.HasValue) ? origPkts.Value + respPkts.Value : null;

        long? missedBytes = JsonHelper.GetOptionalLong(root, "missed_bytes");
        var connState = JsonHelper.GetOptionalString(root, "conn_state");
        var history = JsonHelper.GetOptionalString(root, "history");

        var (direction, initiatorKnown) = ResolveDirection(history, connState);

        var missingReasons = new Dictionary<string, MissingReason>();
        if (!totalL3Bytes.HasValue) missingReasons["l3_bytes"] = MissingReason.not_observed;
        if (!totalL4Bytes.HasValue) missingReasons["l4_payload_bytes"] = MissingReason.not_observed;
        if (!totalPkts.HasValue) missingReasons["packets"] = MissingReason.not_observed;
        if (!missedBytes.HasValue) missingReasons["missed_bytes"] = MissingReason.not_observed;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = !string.IsNullOrWhiteSpace(entry.NativeRecordId) ? entry.NativeRecordId : uid;
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.flow_summary);

        return MissingReasonNormalizer.ApplySchemaDefaults(new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_summary,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(uid, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, direction, initiatorKnown, new NetworkAccounting(
                Packets: totalPkts,
                L3Bytes: totalL3Bytes,
                L4PayloadBytes: totalL4Bytes,
                WireBytes: null,
                OrigPackets: origPkts,
                RespPackets: respPkts,
                OrigL3Bytes: origIpBytes,
                RespL3Bytes: respIpBytes,
                OrigL4PayloadBytes: origBytes,
                RespL4PayloadBytes: respBytes,
                OrigWireBytes: null,
                RespWireBytes: null)),
            new FlowSummaryPayload(FlowStage.final, durationSeconds, connState, history, true, AppProtocolNormalizer.Normalize(JsonHelper.GetOptionalString(root, "service")), flowStartTime, flowEndTime),
            new ObservationQuality(missedBytes > 0, false, missedBytes, null, missingReasons, skewAdjusted, skewMs),
            entry.RawRecordRef,
            entry.RawRecordHash
        ));
    }

    private static (Direction Direction, bool InitiatorKnown) ResolveDirection(string? history, string? connState)
    {
        if (string.Equals(connState, "OTH", StringComparison.OrdinalIgnoreCase))
            return (Direction.unknown, false);

        if (!string.IsNullOrEmpty(history) && char.IsLower(history[0]))
            return (Direction.unknown, false);

        return (Direction.initiator_to_responder, true);
    }

    private static double? ReadStrictOptionalNonNegativeDouble(System.Text.Json.JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind == System.Text.Json.JsonValueKind.Null)
            return null;

        if (el.ValueKind != System.Text.Json.JsonValueKind.Number || !el.TryGetDouble(out var value) || !double.IsFinite(value) || value < 0)
            throw new FormatException($"Zeek conn property '{name}' must be a finite non-negative number.");

        return value;
    }

    private static DateTimeOffset SafeAddSeconds(DateTimeOffset start, double seconds)
    {
        var ticks = Math.Round(seconds * TimeSpan.TicksPerSecond);
        if (!double.IsFinite(ticks) || ticks < 0 || ticks > (DateTimeOffset.MaxValue.UtcTicks - start.UtcTicks))
            throw new FormatException($"Zeek conn duration '{seconds}' overflows valid timestamp range.");

        return start.AddTicks((long)ticks);
    }
}
