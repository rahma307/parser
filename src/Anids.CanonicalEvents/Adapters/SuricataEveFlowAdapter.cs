using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

/// <summary>
/// Normalizes Suricata EVE flow summary records (event_type = "flow") into canonical flow_summary events.
/// </summary>
public sealed class SuricataEveFlowAdapter : ISensorAdapter
{
    private static readonly Regex ExplicitOffsetRegex = new(@"(?:[Zz]|[+-]\d{2}:?\d{2})$", RegexOptions.Compiled);

    public bool CanHandle(NativeArchiveEntry entry)
    {
        if (!string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
            return false;
        using var doc = entry.ParsePayload();
        return CanHandle(entry, doc.RootElement);
    }

    public bool CanHandle(NativeArchiveEntry entry, JsonElement root)
    {
        if (!string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
            return false;
        return string.Equals(JsonHelper.GetOptionalString(root, "event_type"), "flow", StringComparison.OrdinalIgnoreCase);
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
        JsonElement root,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc)
    {

        var flowId = root.TryGetProperty("flow_id", out var fid) ? fid.ToString() : null;
        var srcIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("src_ip").GetString(), "src_ip");
        var srcPort = JsonHelper.GetOptionalInt(root, "src_port");
        var dstIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("dest_ip").GetString(), "dest_ip");
        var dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

        var recordTimestamp = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");

        long? totalPkts = null;
        long? totalWireBytes = null;
        long? pktsToServer = null;
        long? pktsToClient = null;
        long? bytesToServer = null;
        long? bytesToClient = null;
        double? ageSeconds = null;
        DateTimeOffset? rawFlowStart = null;
        DateTimeOffset? rawFlowEnd = null;
        string? flowState = null;

        if (root.TryGetProperty("flow", out var flowEl) && flowEl.ValueKind != JsonValueKind.Null)
        {
            if (flowEl.ValueKind != JsonValueKind.Object)
                throw new FormatException("Suricata flow property 'flow' must be a JSON object.");

            pktsToServer = JsonHelper.GetOptionalLong(flowEl, "pkts_toserver");
            pktsToClient = JsonHelper.GetOptionalLong(flowEl, "pkts_toclient");
            if (pktsToServer.HasValue && pktsToClient.HasValue)
                totalPkts = pktsToServer.Value + pktsToClient.Value;

            // Suricata src/flow.c accumulates GET_PKT_LEN(p) (full captured frame including L2 header) -> WireBytes.
            bytesToServer = JsonHelper.GetOptionalLong(flowEl, "bytes_toserver");
            bytesToClient = JsonHelper.GetOptionalLong(flowEl, "bytes_toclient");
            if (bytesToServer.HasValue && bytesToClient.HasValue)
                totalWireBytes = bytesToServer.Value + bytesToClient.Value;

            rawFlowStart = ReadStrictOptionalTimestampUtc(flowEl, "start");
            rawFlowEnd = ReadStrictOptionalTimestampUtc(flowEl, "end");
            ageSeconds = ReadStrictOptionalNonNegativeDouble(flowEl, "age");
            flowState = JsonHelper.GetOptionalString(flowEl, "state");
        }

        DateTimeOffset? flowStartTime;
        DateTimeOffset? flowEndTime;
        DateTimeOffset eventTime;
        double? durationSeconds;

        if (rawFlowStart.HasValue && rawFlowEnd.HasValue)
        {
            if (rawFlowEnd.Value < rawFlowStart.Value)
                throw new FormatException("Suricata flow.end cannot be earlier than flow.start.");

            flowStartTime = rawFlowStart.Value;
            flowEndTime = rawFlowEnd.Value;
            eventTime = flowEndTime.Value;
            durationSeconds = ageSeconds ?? (flowEndTime.Value - flowStartTime.Value).TotalSeconds;
        }
        else if (rawFlowStart.HasValue && ageSeconds.HasValue)
        {
            flowStartTime = rawFlowStart.Value;
            flowEndTime = SafeAddSeconds(flowStartTime.Value, ageSeconds.Value);
            eventTime = flowEndTime.Value;
            durationSeconds = ageSeconds;
        }
        else if (rawFlowEnd.HasValue)
        {
            flowStartTime = null;
            flowEndTime = rawFlowEnd.Value;
            eventTime = flowEndTime.Value;
            durationSeconds = ageSeconds;
        }
        else if (rawFlowStart.HasValue)
        {
            // Case #6: flow.start known, flow.end and flow.age absent -> keep FlowEndTime null, fall back EventTime to timestamp.
            flowStartTime = rawFlowStart.Value;
            flowEndTime = null;
            eventTime = recordTimestamp;
            durationSeconds = null;
        }
        else if (ageSeconds.HasValue)
        {
            flowStartTime = SafeSubtractSeconds(recordTimestamp, ageSeconds.Value);
            flowEndTime = recordTimestamp;
            eventTime = recordTimestamp;
            durationSeconds = ageSeconds;
        }
        else
        {
            flowStartTime = null;
            flowEndTime = recordTimestamp;
            eventTime = recordTimestamp;
            durationSeconds = null;
        }

        var (observedTime, skewAdjusted, skewMs) = ClockSkewNormalizer.ResolveObservedTime(root, entry, eventTime);

        var missingReasons = new Dictionary<string, MissingReason>();
        if (!totalPkts.HasValue) missingReasons["packets"] = MissingReason.not_observed;
        if (!totalWireBytes.HasValue) missingReasons["wire_bytes"] = MissingReason.not_observed;
        missingReasons["l3_bytes"] = MissingReason.not_observed;
        missingReasons["l4_payload_bytes"] = MissingReason.not_observed;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = !string.IsNullOrWhiteSpace(entry.NativeRecordId)
            ? entry.NativeRecordId
            : (!string.IsNullOrWhiteSpace(flowId)
                ? flowId
                : $"suricata-flow-v2:{eventTime.UtcTicks}:{entry.RawRecordHash}");
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.flow_summary);

        return MissingReasonNormalizer.ApplySchemaDefaults(new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_summary,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(flowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.initiator_to_responder, true, new NetworkAccounting(
                Packets: totalPkts,
                L3Bytes: null,
                L4PayloadBytes: null,
                WireBytes: totalWireBytes,
                OrigPackets: pktsToServer,
                RespPackets: pktsToClient,
                OrigL3Bytes: null,
                RespL3Bytes: null,
                OrigL4PayloadBytes: null,
                RespL4PayloadBytes: null,
                OrigWireBytes: bytesToServer,
                RespWireBytes: bytesToClient)),
            new FlowSummaryPayload(FlowStage.final, durationSeconds, flowState, null, true, AppProtocolNormalizer.Normalize(JsonHelper.GetOptionalString(root, "app_proto")), flowStartTime, flowEndTime),
            new ObservationQuality(false, false, null, null, missingReasons, skewAdjusted, skewMs),
            entry.RawRecordRef,
            entry.RawRecordHash
        ));
    }

    private static DateTimeOffset? ReadStrictOptionalTimestampUtc(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null)
            return null;

        if (el.ValueKind == JsonValueKind.String)
        {
            var raw = el.GetString();
            if (string.IsNullOrWhiteSpace(raw))
                throw new FormatException($"Suricata flow timestamp '{name}' cannot be empty or whitespace.");

            var trimmed = raw.Trim();
            if (!ExplicitOffsetRegex.IsMatch(trimmed))
                throw new FormatException($"Suricata flow timestamp '{name}' ('{trimmed}') must include an explicit UTC ('Z') or timezone offset.");

            return DateTimeOffset.Parse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();
        }

        if (el.ValueKind == JsonValueKind.Number)
        {
            if (!el.TryGetDouble(out var epochSeconds) || !double.IsFinite(epochSeconds))
                throw new FormatException($"Suricata flow numeric timestamp '{name}' must be finite Unix epoch seconds.");

            var ticks = Math.Round(epochSeconds * TimeSpan.TicksPerSecond);
            var minTicks = DateTimeOffset.MinValue.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
            var maxTicks = DateTimeOffset.MaxValue.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
            if (!double.IsFinite(ticks) || ticks < minTicks || ticks > maxTicks)
                throw new FormatException($"Suricata flow numeric timestamp '{name}' overflows valid timestamp range.");

            return DateTimeOffset.UnixEpoch.AddTicks((long)ticks);
        }

        throw new FormatException($"Suricata flow timestamp '{name}' must be an ISO-8601 string with offset or Unix epoch seconds number.");
    }

    private static double? ReadStrictOptionalNonNegativeDouble(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null)
            return null;

        if (el.ValueKind != JsonValueKind.Number || !el.TryGetDouble(out var value) || !double.IsFinite(value) || value < 0)
            throw new FormatException($"Suricata flow property '{name}' must be a finite non-negative number.");

        return value;
    }

    private static DateTimeOffset SafeAddSeconds(DateTimeOffset start, double seconds)
    {
        var ticks = Math.Round(seconds * TimeSpan.TicksPerSecond);
        if (!double.IsFinite(ticks) || ticks < 0 || ticks > (DateTimeOffset.MaxValue.UtcTicks - start.UtcTicks))
            throw new FormatException($"Suricata flow age '{seconds}' overflows valid timestamp range.");

        return start.AddTicks((long)ticks);
    }

    private static DateTimeOffset SafeSubtractSeconds(DateTimeOffset end, double seconds)
    {
        var ticks = Math.Round(seconds * TimeSpan.TicksPerSecond);
        if (!double.IsFinite(ticks) || ticks < 0 || ticks > (end.UtcTicks - DateTimeOffset.MinValue.UtcTicks))
            throw new FormatException($"Suricata flow age '{seconds}' underflows valid timestamp range.");

        return end.AddTicks(-(long)ticks);
    }
}