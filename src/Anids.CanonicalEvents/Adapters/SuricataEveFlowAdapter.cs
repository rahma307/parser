using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

/// <summary>
/// Normalizes Suricata EVE flow summary records (event_type = "flow") into canonical flow_summary events.
/// </summary>
public sealed class SuricataEveFlowAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry)
    {
        if (!string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
            return false;
        using var doc = entry.ParsePayload();
        return string.Equals(JsonHelper.GetOptionalString(doc.RootElement, "event_type"), "flow", StringComparison.OrdinalIgnoreCase);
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

        var flowId = root.TryGetProperty("flow_id", out var fid) ? fid.ToString() : null;
        var srcIp = root.GetProperty("src_ip").GetString();
        var srcPort = JsonHelper.GetOptionalInt(root, "src_port");
        var dstIp = root.GetProperty("dest_ip").GetString();
        var dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

        var eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

        long? totalPkts = null;
        long? totalL3Bytes = null;
        double? durationSeconds = null;
        string? flowState = null;

        if (root.TryGetProperty("flow", out var flowEl))
        {
            var pktsToServer = JsonHelper.GetOptionalLong(flowEl, "pkts_toserver");
            var pktsToClient = JsonHelper.GetOptionalLong(flowEl, "pkts_toclient");
            if (pktsToServer.HasValue && pktsToClient.HasValue)
                totalPkts = pktsToServer.Value + pktsToClient.Value;

            var bytesToServer = JsonHelper.GetOptionalLong(flowEl, "bytes_toserver");
            var bytesToClient = JsonHelper.GetOptionalLong(flowEl, "bytes_toclient");
            if (bytesToServer.HasValue && bytesToClient.HasValue)
                totalL3Bytes = bytesToServer.Value + bytesToClient.Value;

            durationSeconds = JsonHelper.GetOptionalDouble(flowEl, "age");
            flowState = JsonHelper.GetOptionalString(flowEl, "state");
        }

        //var missingReasons = new Dictionary<string, MissingReason>();
        //if (!totalPkts.HasValue) missingReasons["packets"] = MissingReason.not_observed;
        //if (!totalL3Bytes.HasValue) missingReasons["l3_bytes"] = MissingReason.not_observed;

        var missingReasons = new Dictionary<string, MissingReason>();
        if (!totalPkts.HasValue) missingReasons["packets"] = MissingReason.not_observed;
        if (!totalL3Bytes.HasValue) missingReasons["l3_bytes"] = MissingReason.not_observed;
        missingReasons["l4_payload_bytes"] = MissingReason.not_observed;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = entry.NativeRecordId ?? flowId ?? $"suricata-flow:{eventTime.ToUnixTimeMilliseconds()}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.flow_summary);

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.flow_summary,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(flowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.initiator_to_responder, true, new NetworkAccounting(totalPkts, totalL3Bytes, null, null)),
            new FlowSummaryPayload(FlowStage.final, durationSeconds, flowState, null, true, JsonHelper.GetOptionalString(root, "app_proto")),
            new ObservationQuality(false, false, null, null, missingReasons),
            entry.RawRecordRef,
            entry.RawRecordHash
        );
    }
}