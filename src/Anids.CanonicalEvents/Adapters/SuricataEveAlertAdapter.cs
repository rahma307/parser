using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class SuricataEveAlertAdapter : ISensorAdapter
{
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
        var evType = JsonHelper.GetOptionalString(root, "event_type");
        return (evType is null && root.TryGetProperty("alert", out _)) ||
               string.Equals(evType, "alert", StringComparison.OrdinalIgnoreCase);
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
        var alertEl = root.GetProperty("alert");
        var gid = JsonHelper.GetOptionalInt(alertEl, "gid");
        var sigId = JsonHelper.GetOptionalLong(alertEl, "signature_id");
        var rev = JsonHelper.GetOptionalInt(alertEl, "rev");
        var txId = JsonHelper.GetOptionalLong(root, "tx_id") ?? JsonHelper.GetOptionalLong(alertEl, "tx_id");
        var pcapCnt = JsonHelper.GetOptionalLong(root, "pcap_cnt");

        var eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
        var (observedTime, skewAdjusted, skewMs) = ClockSkewNormalizer.ResolveObservedTime(root, entry, eventTime);

        var srcIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("src_ip").GetString(), "src_ip");
        var srcPort = JsonHelper.GetOptionalInt(root, "src_port");
        var dstIp = IpAddressNormalizer.NormalizeOptionalOrThrow(root.GetProperty("dest_ip").GetString(), "dest_ip");
        var dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        // Uses 100ns UtcTicks plus Suricata's native rule/packet/transaction discriminators (gid, rev, tx_id, pcap_cnt)
        // so microsecond bursts and same-tick GRO/LRO packets stay distinct without breaking conflict detection
        // or whitespace re-serialization stability. If all discriminators and 100ns UtcTicks match with differing
        // payloads, IdempotentEventStore intentionally raises EventConflictException into Quarantine.
        var gidPart = gid.HasValue && gid.Value != 1 ? $":g-{gid.Value}" : string.Empty;
        var revPart = rev.HasValue ? $":r-{rev.Value}" : string.Empty;
        var txPart = txId.HasValue ? $":tx-{txId.Value}" : string.Empty;
        var pktPart = pcapCnt.HasValue ? $":pkt-{pcapCnt.Value}" : string.Empty;
        var sourceRecordId = !string.IsNullOrWhiteSpace(entry.NativeRecordId)
            ? entry.NativeRecordId
            : $"{flowId ?? "no-flow"}{gidPart}:{sigId ?? 0}{revPart}{txPart}{pktPart}:{eventTime.UtcTicks}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.signature_alert);

        return MissingReasonNormalizer.ApplySchemaDefaults(new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.signature_alert,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(flowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            new SignatureAlertPayload(sigId, JsonHelper.GetOptionalString(alertEl, "signature"), JsonHelper.GetOptionalString(alertEl, "category"), JsonHelper.GetOptionalInt(alertEl, "severity"), rev, AppProtocolNormalizer.Normalize(JsonHelper.GetOptionalString(root, "app_proto"))),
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