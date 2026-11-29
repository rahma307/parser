//using System.Text.Json;
//using Anids.CanonicalEvents.Contracts;
//using Anids.CanonicalEvents.Correlation;
//using Anids.CanonicalEvents.Layer1;

//namespace Anids.CanonicalEvents.Adapters;

//public sealed class DnsTransactionAdapter : ISensorAdapter
//{
//    public bool CanHandle(NativeArchiveEntry entry)
//    {
//        using var doc = entry.ParsePayload();
//        var root = doc.RootElement;
//        if (string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
//            return string.Equals(JsonHelper.GetOptionalString(root, "_log_type"), "dns", StringComparison.OrdinalIgnoreCase);

//        if (string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
//            return string.Equals(JsonHelper.GetOptionalString(root, "event_type"), "dns", StringComparison.OrdinalIgnoreCase);

//        return false;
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
//        var isZeek = string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase);

//        string? srcIp, dstIp, proto, nativeFlowId, qName, qType, rcode;
//        int? srcPort, dstPort, txId;
//        DateTimeOffset eventTime;
//        var answers = new List<string>();

//        if (isZeek)
//        {
//            nativeFlowId = JsonHelper.GetOptionalString(root, "uid");
//            srcIp = JsonHelper.GetOptionalString(root, "id.orig_h");
//            srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
//            dstIp = JsonHelper.GetOptionalString(root, "id.resp_h");
//            dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
//            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "udp").ToLowerInvariant();
//            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
//            qName = JsonHelper.GetOptionalString(root, "query");
//            qType = JsonHelper.GetOptionalString(root, "qtype_name");
//            rcode = JsonHelper.GetOptionalString(root, "rcode_name");
//            txId = JsonHelper.GetOptionalInt(root, "trans_id");
//            if (root.TryGetProperty("answers", out var ansEl) && ansEl.ValueKind == JsonValueKind.Array)
//                answers.AddRange(ansEl.EnumerateArray().Select(a => a.GetString()!).Where(s => s is not null));
//        }
//        else
//        {
//            nativeFlowId = root.TryGetProperty("flow_id", out var fid) ? fid.ToString() : null;
//            srcIp = JsonHelper.GetOptionalString(root, "src_ip");
//            srcPort = JsonHelper.GetOptionalInt(root, "src_port");
//            dstIp = JsonHelper.GetOptionalString(root, "dest_ip");
//            dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
//            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "udp").ToLowerInvariant();
//            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
//            var dnsEl = root.GetProperty("dns");
//            qName = JsonHelper.GetOptionalString(dnsEl, "rrname");
//            qType = JsonHelper.GetOptionalString(dnsEl, "rrtype");
//            rcode = JsonHelper.GetOptionalString(dnsEl, "rcode");
//            txId = JsonHelper.GetOptionalInt(dnsEl, "id");
//            if (dnsEl.TryGetProperty("rdata", out var rdata) && rdata.ValueKind == JsonValueKind.String)
//                answers.Add(rdata.GetString()!);
//        }

//        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

//        var source = new SourceProvenance(
//            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
//            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

//        var sourceRecordId = entry.NativeRecordId ?? $"{nativeFlowId ?? "dns"}:{txId ?? 0}:{qName ?? "unknown"}";
//        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.dns_transaction);

//        return new CanonicalEvent(
//            ContractVersions.CanonicalSchemaName,
//            ContractVersions.CanonicalSchemaVersion,
//            EventType.dns_transaction,
//            eventId,
//            new EventIdentity(producerId, producerEpoch, sourceRecordId),
//            source,
//            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
//            new CorrelationMetadata(nativeFlowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
//            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.initiator_to_responder, true, new NetworkAccounting(null, null, null, null)),
//            new DnsTransactionPayload(qName, qType, rcode, answers, txId),
//            new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>
//            {
//                ["sni"] = MissingReason.not_applicable,
//                ["ja4"] = MissingReason.not_applicable
//            }),
//            entry.RawRecordRef,
//            entry.RawRecordHash
//        );
//    }
//}

using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class DnsTransactionAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry)
    {
        using var doc = entry.ParsePayload();
        var root = doc.RootElement;
        if (string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
        {
            var lt = JsonHelper.GetOptionalString(root, "_log_type");
            if (lt is not null)
                return string.Equals(lt, "dns", StringComparison.OrdinalIgnoreCase);

            return root.TryGetProperty("query", out _) || root.TryGetProperty("trans_id", out _);
        }

        if (string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
            return string.Equals(JsonHelper.GetOptionalString(root, "event_type"), "dns", StringComparison.OrdinalIgnoreCase);

        return false;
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
        var isZeek = string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase);

        string? srcIp, dstIp, proto, nativeFlowId, qName, qType, rcode;
        int? srcPort, dstPort, txId;
        DateTimeOffset eventTime;
        var answers = new List<string>();

        if (isZeek)
        {
            nativeFlowId = JsonHelper.GetOptionalString(root, "uid");
            srcIp = JsonHelper.GetOptionalString(root, "id.orig_h");
            srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
            dstIp = JsonHelper.GetOptionalString(root, "id.resp_h");
            dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "udp").ToLowerInvariant();
            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
            qName = JsonHelper.GetOptionalString(root, "query");
            qType = JsonHelper.GetOptionalString(root, "qtype_name");
            rcode = JsonHelper.GetOptionalString(root, "rcode_name");
            txId = JsonHelper.GetOptionalInt(root, "trans_id");
            if (root.TryGetProperty("answers", out var ansEl) && ansEl.ValueKind == JsonValueKind.Array)
                answers.AddRange(ansEl.EnumerateArray().Select(a => a.GetString()!).Where(s => s is not null));
        }
        else
        {
            nativeFlowId = root.TryGetProperty("flow_id", out var fid) ? fid.ToString() : null;
            srcIp = JsonHelper.GetOptionalString(root, "src_ip");
            srcPort = JsonHelper.GetOptionalInt(root, "src_port");
            dstIp = JsonHelper.GetOptionalString(root, "dest_ip");
            dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "udp").ToLowerInvariant();
            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
            var dnsEl = root.GetProperty("dns");
            qName = JsonHelper.GetOptionalString(dnsEl, "rrname");
            qType = JsonHelper.GetOptionalString(dnsEl, "rrtype");
            rcode = JsonHelper.GetOptionalString(dnsEl, "rcode");
            txId = JsonHelper.GetOptionalInt(dnsEl, "id");
            if (dnsEl.TryGetProperty("rdata", out var rdata) && rdata.ValueKind == JsonValueKind.String)
                answers.Add(rdata.GetString()!);
        }

        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = entry.NativeRecordId ?? $"{nativeFlowId ?? "dns"}:{txId ?? 0}:{qName ?? "unknown"}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.dns_transaction);

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.dns_transaction,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(nativeFlowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.initiator_to_responder, true, new NetworkAccounting(null, null, null, null)),
            new DnsTransactionPayload(qName, qType, rcode, answers, txId),
            new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>
            {
                ["sni"] = MissingReason.not_applicable,
                ["ja4"] = MissingReason.not_applicable
            }),
            entry.RawRecordRef,
            entry.RawRecordHash
        );
    }
}