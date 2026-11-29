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

using System.Globalization;
using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class DnsTransactionAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry)
    {
        if (!string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
            return false;

        using var doc = entry.ParsePayload();
        return CanHandle(entry, doc.RootElement);
    }

    public bool CanHandle(NativeArchiveEntry entry, JsonElement root)
    {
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
        var isZeek = string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase);

        string? srcIp, dstIp, proto, nativeFlowId, qName, qType, rcode;
        int? srcPort, dstPort, txId;
        DateTimeOffset eventTime;
        Direction direction;
        bool initiatorKnown;
        var answers = new List<string>();
        IReadOnlyList<DnsAnswerRecord>? answerDetails = null;
        string fallbackSourceRecordId;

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
            direction = Direction.initiator_to_responder;
            initiatorKnown = true;

            if (root.TryGetProperty("answers", out var ansEl) && ansEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in ansEl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String &&
                        item.GetString() is { } ansStr &&
                        !string.IsNullOrWhiteSpace(ansStr))
                    {
                        answers.Add(ansStr);
                    }
                }
            }

            var idPart = txId.HasValue ? txId.Value.ToString(CultureInfo.InvariantCulture) : "none";
            fallbackSourceRecordId =
                $"zeek:{nativeFlowId ?? "no-uid"}:id-{idPart}:{qName ?? "unknown"}:{qType ?? "unknown"}:{entry.RawRecordHash}";
        }
        else
        {
            if (!root.TryGetProperty("dns", out var dnsEl) || dnsEl.ValueKind != JsonValueKind.Object)
                throw new FormatException("Suricata DNS event is missing a valid 'dns' object.");

            nativeFlowId = ReadOptionalFlowId(root);
            srcIp = JsonHelper.GetOptionalString(root, "src_ip");
            srcPort = JsonHelper.GetOptionalInt(root, "src_port");
            dstIp = JsonHelper.GetOptionalString(root, "dest_ip");
            dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "udp").ToLowerInvariant();
            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");

            (var dnsKind, direction, initiatorKnown) = ClassifySuricataDnsType(JsonHelper.GetOptionalString(dnsEl, "type"));
            (qName, qType) = ReadSuricataQueryInfo(dnsEl);
            rcode = JsonHelper.GetOptionalString(dnsEl, "rcode");
            txId = JsonHelper.GetOptionalInt(dnsEl, "id");
            var suricataTxId = JsonHelper.GetOptionalLong(dnsEl, "tx_id");

            var details = ExtractSuricataAnswers(dnsEl, qName, qType, answers);
            if (details.Count > 0)
                answerDetails = details;

            var idPart = txId.HasValue ? txId.Value.ToString(CultureInfo.InvariantCulture) : "none";
            var txPart = suricataTxId.HasValue ? suricataTxId.Value.ToString(CultureInfo.InvariantCulture) : "none";
            fallbackSourceRecordId =
                $"suricata:{nativeFlowId ?? "no-flow"}:id-{idPart}:tx-{txPart}:{dnsKind}:{qName ?? "unknown"}:{qType ?? "unknown"}:{entry.RawRecordHash}";
        }

        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = !string.IsNullOrWhiteSpace(entry.NativeRecordId)
            ? entry.NativeRecordId
            : fallbackSourceRecordId;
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
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, direction, initiatorKnown, new NetworkAccounting(null, null, null, null)),
            new DnsTransactionPayload(qName, qType, rcode, answers, txId, answerDetails),
            new ObservationQuality(false, false, null, null, new Dictionary<string, MissingReason>
            {
                ["sni"] = MissingReason.not_applicable,
                ["ja4"] = MissingReason.not_applicable
            }),
            entry.RawRecordRef,
            entry.RawRecordHash
        );
    }

    private static string? ReadOptionalFlowId(JsonElement root)
    {
        if (!root.TryGetProperty("flow_id", out var fid))
            return null;

        return fid.ValueKind switch
        {
            JsonValueKind.String => fid.GetString(),
            JsonValueKind.Number => fid.GetRawText(),
            _ => null
        };
    }

    private static (string DnsKind, Direction Direction, bool InitiatorKnown) ClassifySuricataDnsType(string? rawType) =>
        rawType?.Trim().ToLowerInvariant() switch
        {
            "query" or "request" => ("query", Direction.initiator_to_responder, true),
            "answer" or "response" => ("answer", Direction.responder_to_initiator, true),
            _ => ("unknown", Direction.unknown, false)
        };

    private static (string? QueryName, string? QueryType) ReadSuricataQueryInfo(JsonElement dnsEl)
    {
        var qName = JsonHelper.GetOptionalString(dnsEl, "rrname");
        var qType = JsonHelper.GetOptionalString(dnsEl, "rrtype");

        if ((qName is null || qType is null) &&
            dnsEl.TryGetProperty("queries", out var queriesEl) &&
            queriesEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var q in queriesEl.EnumerateArray())
            {
                if (q.ValueKind != JsonValueKind.Object)
                    continue;

                qName ??= JsonHelper.GetOptionalString(q, "rrname");
                qType ??= JsonHelper.GetOptionalString(q, "rrtype");
                if (qName is not null || qType is not null)
                    break;
            }
        }

        return (qName, qType);
    }

    private static List<DnsAnswerRecord> ExtractSuricataAnswers(
        JsonElement dnsEl,
        string? qName,
        string? qType,
        List<string> answers)
    {
        var details = new List<DnsAnswerRecord>();

        if (dnsEl.TryGetProperty("answers", out var answersEl) && answersEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in answersEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                {
                    var data = JsonHelper.GetOptionalString(item, "rdata");
                    if (string.IsNullOrWhiteSpace(data))
                        continue;

                    var rName = JsonHelper.GetOptionalString(item, "rrname");
                    var rType = JsonHelper.GetOptionalString(item, "rrtype");
                    var ttl = JsonHelper.GetOptionalLong(item, "ttl");
                    answers.Add(data);
                    details.Add(new DnsAnswerRecord(rName, rType, ttl, data));
                }
                else if (item.ValueKind == JsonValueKind.String &&
                         item.GetString() is { } dataStr &&
                         !string.IsNullOrWhiteSpace(dataStr))
                {
                    answers.Add(dataStr);
                    details.Add(new DnsAnswerRecord(qName, qType, null, dataStr));
                }
            }
        }

        if (details.Count == 0 &&
            dnsEl.TryGetProperty("rdata", out var rdataEl) &&
            rdataEl.ValueKind == JsonValueKind.String &&
            rdataEl.GetString() is { } rdataStr &&
            !string.IsNullOrWhiteSpace(rdataStr))
        {
            var topTtl = JsonHelper.GetOptionalLong(dnsEl, "ttl");
            answers.Add(rdataStr);
            details.Add(new DnsAnswerRecord(qName, qType, topTtl, rdataStr));
        }

        return details;
    }
}