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
        var sigId = JsonHelper.GetOptionalLong(alertEl, "signature_id");

        var eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

        var srcIp = root.GetProperty("src_ip").GetString();
        var srcPort = JsonHelper.GetOptionalInt(root, "src_port");
        var dstIp = root.GetProperty("dest_ip").GetString();
        var dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
        var proto = root.GetProperty("proto").GetString()!.ToLowerInvariant();

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = entry.NativeRecordId ?? $"{flowId ?? "no-flow"}:{sigId ?? 0}:{eventTime.ToUnixTimeMilliseconds()}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.signature_alert);

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.signature_alert,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(flowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            new SignatureAlertPayload(sigId, JsonHelper.GetOptionalString(alertEl, "signature"), JsonHelper.GetOptionalString(alertEl, "category"), JsonHelper.GetOptionalInt(alertEl, "severity"), JsonHelper.GetOptionalInt(alertEl, "rev"), AppProtocolNormalizer.Normalize(JsonHelper.GetOptionalString(root, "app_proto"))),
            new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>
            {
                ["packets"] = MissingReason.not_applicable,
                ["l4_payload_bytes"] = MissingReason.not_applicable
            }),
            entry.RawRecordRef,
            entry.RawRecordHash
        );
    }
}