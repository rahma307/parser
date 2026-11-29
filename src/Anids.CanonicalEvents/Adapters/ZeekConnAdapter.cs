////using Anids.CanonicalEvents.Contracts;
////using Anids.CanonicalEvents.Correlation;
////using Anids.CanonicalEvents.Layer1;

////namespace Anids.CanonicalEvents.Adapters;

////public sealed class ZeekConnAdapter : ISensorAdapter
////{
////    public bool CanHandle(NativeArchiveEntry entry)
////    {
////        if (!string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
////            return false;
////        using var doc = entry.ParsePayload();
////        var logType = JsonHelper.GetOptionalString(doc.RootElement, "_log_type");
////        return logType is null || string.Equals(logType, "conn", StringComparison.OrdinalIgnoreCase);
////    }

////    public CanonicalEvent Normalize(
////        NativeArchiveEntry entry,
////        string producerId,
////        string producerEpoch,
////        ushort communityIdSeed,
////        DateTimeOffset ingestTimeUtc)
////    {
////        using var doc = entry.ParsePayload();
////        var root = doc.RootElement;

////        var uid = root.GetProperty("uid").GetString()!;
////        var srcIp = root.GetProperty("id.orig_h").GetString();
////        var srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
////        var dstIp = root.GetProperty("id.resp_h").GetString();
////        var dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
////        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

////        var eventTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
////        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

////        var origBytes = JsonHelper.GetOptionalLong(root, "orig_bytes");
////        var respBytes = JsonHelper.GetOptionalLong(root, "resp_bytes");
////        long? totalL4Bytes = (origBytes.HasValue && respBytes.HasValue) ? origBytes.Value + respBytes.Value : null;

////        var origPkts = JsonHelper.GetOptionalLong(root, "orig_pkts");
////        var respPkts = JsonHelper.GetOptionalLong(root, "resp_pkts");
////        long? totalPkts = (origPkts.HasValue && respPkts.HasValue) ? origPkts.Value + respPkts.Value : null;

////        long? missedBytes = JsonHelper.GetOptionalLong(root, "missed_bytes");

////        var missingReasons = new Dictionary<string, MissingReason>();
////        if (!totalL4Bytes.HasValue) missingReasons["l4_payload_bytes"] = MissingReason.not_observed;
////        if (!totalPkts.HasValue) missingReasons["packets"] = MissingReason.not_observed;
////        if (!missedBytes.HasValue) missingReasons["missed_bytes"] = MissingReason.not_observed;

////        var source = new SourceProvenance(
////            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
////            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

////        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, uid, EventType.flow_summary);

////        return new CanonicalEvent(
////            ContractVersions.CanonicalSchemaName,
////            ContractVersions.CanonicalSchemaVersion,
////            EventType.flow_summary,
////            eventId,
////            new EventIdentity(producerId, producerEpoch, uid),
////            source,
////            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
////            new CorrelationMetadata(uid, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
////            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.initiator_to_responder, true, new NetworkAccounting(totalPkts, null, totalL4Bytes, null)),
////            new FlowSummaryPayload(FlowStage.final, JsonHelper.GetOptionalDouble(root, "duration"), JsonHelper.GetOptionalString(root, "conn_state"), JsonHelper.GetOptionalString(root, "history"), true, JsonHelper.GetOptionalString(root, "service")),
////            new ObservationQuality(missedBytes > 0, false, missedBytes, null, missingReasons),
////            entry.RawRecordRef,
////            entry.RawRecordHash
////        );
////    }
////}

//using Anids.CanonicalEvents.Contracts;
//using Anids.CanonicalEvents.Correlation;
//using Anids.CanonicalEvents.Layer1;

//namespace Anids.CanonicalEvents.Adapters;

//public sealed class ZeekConnAdapter : ISensorAdapter
//{
//    public bool CanHandle(NativeArchiveEntry entry)
//    {
//        if (!string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
//            return false;
//        using var doc = entry.ParsePayload();
//        var logType = JsonHelper.GetOptionalString(doc.RootElement, "_log_type");
//        return logType is null || string.Equals(logType, "conn", StringComparison.OrdinalIgnoreCase);
//    }

//    public CanonicalEvent Normalize(
//        NativeArchiveEntry entry,
//        string producerId,
//        string producerEpoch,
//        ushort communityIdSeed,
//        DateTimeOffset ingestTimeUtc)
//    {
//        using var doc = entry.ParsePayload();
//        var root = doc.RootElement;

//        var uid = root.GetProperty("uid").GetString()!;
//        var srcIp = root.GetProperty("id.orig_h").GetString();
//        var srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
//        var dstIp = root.GetProperty("id.resp_h").GetString();
//        var dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
//        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

//        var eventTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
//        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

//        var origBytes = JsonHelper.GetOptionalLong(root, "orig_bytes");
//        var respBytes = JsonHelper.GetOptionalLong(root, "resp_bytes");
//        long? totalL4Bytes = (origBytes.HasValue && respBytes.HasValue) ? origBytes.Value + respBytes.Value : null;

//        var origIpBytes = JsonHelper.GetOptionalLong(root, "orig_ip_bytes");
//        var respIpBytes = JsonHelper.GetOptionalLong(root, "resp_ip_bytes");
//        long? totalL3Bytes = (origIpBytes.HasValue && respIpBytes.HasValue) ? origIpBytes.Value + respIpBytes.Value : null;

//        var origPkts = JsonHelper.GetOptionalLong(root, "orig_pkts");
//        var respPkts = JsonHelper.GetOptionalLong(root, "resp_pkts");
//        long? totalPkts = (origPkts.HasValue && respPkts.HasValue) ? origPkts.Value + respPkts.Value : null;

//        long? missedBytes = JsonHelper.GetOptionalLong(root, "missed_bytes");
//        var connState = JsonHelper.GetOptionalString(root, "conn_state");
//        var history = JsonHelper.GetOptionalString(root, "history");

//        var (direction, initiatorKnown) = ResolveDirection(history, connState);

//        var missingReasons = new Dictionary<string, MissingReason>();
//        if (!totalL3Bytes.HasValue) missingReasons["l3_bytes"] = MissingReason.not_observed;
//        if (!totalL4Bytes.HasValue) missingReasons["l4_payload_bytes"] = MissingReason.not_observed;
//        if (!totalPkts.HasValue) missingReasons["packets"] = MissingReason.not_observed;
//        if (!missedBytes.HasValue) missingReasons["missed_bytes"] = MissingReason.not_observed;

//        var source = new SourceProvenance(
//            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
//            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

//        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, uid, EventType.flow_summary);

//        return new CanonicalEvent(
//            ContractVersions.CanonicalSchemaName,
//            ContractVersions.CanonicalSchemaVersion,
//            EventType.flow_summary,
//            eventId,
//            new EventIdentity(producerId, producerEpoch, uid),
//            source,
//            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
//            new CorrelationMetadata(uid, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
//            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, direction, initiatorKnown, new NetworkAccounting(totalPkts, totalL3Bytes, totalL4Bytes, null)),
//            new FlowSummaryPayload(FlowStage.final, JsonHelper.GetOptionalDouble(root, "duration"), connState, history, true, JsonHelper.GetOptionalString(root, "service")),
//            new ObservationQuality(missedBytes > 0, false, missedBytes, null, missingReasons),
//            entry.RawRecordRef,
//            entry.RawRecordHash
//        );
//    }

//    private static (Direction Direction, bool InitiatorKnown) ResolveDirection(string? history, string? connState)
//    {
//        if (string.Equals(connState, "OTH", StringComparison.OrdinalIgnoreCase))
//            return (Direction.unknown, false);

//        if (!string.IsNullOrEmpty(history) && char.IsLower(history[0]))
//            return (Direction.unknown, false);

//        return (Direction.initiator_to_responder, true);
//    }
//}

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
            root.TryGetProperty("server_name", out _) ||
            root.TryGetProperty("ssl_history", out _) ||
            root.TryGetProperty("pkts_proc", out _) ||
            root.TryGetProperty("pkts_dropped", out _))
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
        var srcIp = root.GetProperty("id.orig_h").GetString();
        var srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
        var dstIp = root.GetProperty("id.resp_h").GetString();
        var dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

        var flowStartTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
        var durationSeconds = ReadStrictOptionalNonNegativeDouble(root, "duration");
        DateTimeOffset? flowEndTime = durationSeconds.HasValue
            ? SafeAddSeconds(flowStartTime, durationSeconds.Value)
            : null;
        var eventTime = flowEndTime ?? flowStartTime;
        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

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

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_summary,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(uid, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, direction, initiatorKnown, new NetworkAccounting(totalPkts, totalL3Bytes, totalL4Bytes, null)),
            new FlowSummaryPayload(FlowStage.final, durationSeconds, connState, history, true, JsonHelper.GetOptionalString(root, "service"), flowStartTime, flowEndTime),
            new ObservationQuality(missedBytes > 0, false, missedBytes, null, missingReasons),
            entry.RawRecordRef,
            entry.RawRecordHash
        );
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