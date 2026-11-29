//using Anids.CanonicalEvents.Contracts;
//using Anids.CanonicalEvents.Correlation;
//using Anids.CanonicalEvents.Layer1;

//namespace Anids.CanonicalEvents.Adapters;

//public sealed class TlsObservationAdapter : ISensorAdapter
//{
//    public bool CanHandle(NativeArchiveEntry entry)
//    {
//        using var doc = entry.ParsePayload();
//        var root = doc.RootElement;
//        if (string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
//        {
//            var lt = JsonHelper.GetOptionalString(root, "_log_type");
//            return string.Equals(lt, "ssl", StringComparison.OrdinalIgnoreCase) ||
//                   string.Equals(lt, "tls", StringComparison.OrdinalIgnoreCase);
//        }

//        if (string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
//            return string.Equals(JsonHelper.GetOptionalString(root, "event_type"), "tls", StringComparison.OrdinalIgnoreCase);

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

//        string? srcIp, dstIp, proto, nativeFlowId, version, sni, alpn, ja4, cipher;
//        int? srcPort, dstPort;
//        bool? resumed;
//        bool echDetected;
//        DateTimeOffset eventTime;

//        if (isZeek)
//        {
//            nativeFlowId = JsonHelper.GetOptionalString(root, "uid");
//            srcIp = JsonHelper.GetOptionalString(root, "id.orig_h");
//            srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
//            dstIp = JsonHelper.GetOptionalString(root, "id.resp_h");
//            dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
//            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "tcp").ToLowerInvariant();
//            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
//            version = JsonHelper.GetOptionalString(root, "version");
//            sni = JsonHelper.GetOptionalString(root, "server_name");
//            alpn = JsonHelper.GetOptionalString(root, "next_protocol");
//            ja4 = JsonHelper.GetOptionalString(root, "ja4");
//            cipher = JsonHelper.GetOptionalString(root, "cipher");
//            resumed = JsonHelper.GetOptionalBool(root, "resumed");
//            echDetected = JsonHelper.GetOptionalBool(root, "ech") ?? false;
//        }
//        else
//        {
//            nativeFlowId = root.TryGetProperty("flow_id", out var fid) ? fid.ToString() : null;
//            srcIp = JsonHelper.GetOptionalString(root, "src_ip");
//            srcPort = JsonHelper.GetOptionalInt(root, "src_port");
//            dstIp = JsonHelper.GetOptionalString(root, "dest_ip");
//            dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
//            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "tcp").ToLowerInvariant();
//            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
//            var tlsEl = root.GetProperty("tls");
//            version = JsonHelper.GetOptionalString(tlsEl, "version");
//            sni = JsonHelper.GetOptionalString(tlsEl, "sni");
//            alpn = JsonHelper.GetOptionalString(tlsEl, "alpn");
//            ja4 = JsonHelper.GetOptionalString(tlsEl, "ja4");
//            cipher = JsonHelper.GetOptionalString(tlsEl, "cipher");
//            resumed = JsonHelper.GetOptionalBool(tlsEl, "session_resumed");
//            echDetected = JsonHelper.GetOptionalBool(tlsEl, "ech") ?? false;
//        }

//        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

//        var missing = new Dictionary<string, MissingReason>();
//        if (sni is null) missing["sni"] = echDetected ? MissingReason.encrypted_or_hidden : MissingReason.not_observed;
//        if (ja4 is null) missing["ja4"] = MissingReason.not_observed;

//        var source = new SourceProvenance(
//            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
//            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

//        var sourceRecordId = entry.NativeRecordId ?? $"{nativeFlowId ?? "tls"}:{eventTime.ToUnixTimeMilliseconds()}";
//        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.tls_observation);

//        return new CanonicalEvent(
//            ContractVersions.CanonicalSchemaName,
//            ContractVersions.CanonicalSchemaVersion,
//            EventType.tls_observation,
//            eventId,
//            new EventIdentity(producerId, producerEpoch, sourceRecordId),
//            source,
//            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
//            new CorrelationMetadata(nativeFlowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
//            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.initiator_to_responder, true, new NetworkAccounting(null, null, null, null)),
//            new TlsObservationPayload(version, sni, alpn, ja4, cipher, resumed),
//            new ObservationQuality(false, false, null, null, missing),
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

public sealed class TlsObservationAdapter : ISensorAdapter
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
            {
                return string.Equals(lt, "ssl", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(lt, "tls", StringComparison.OrdinalIgnoreCase);
            }

            return root.TryGetProperty("server_name", out _) ||
                   root.TryGetProperty("ssl_history", out _) ||
                   root.TryGetProperty("cipher", out _) ||
                   root.TryGetProperty("established", out _);
        }

        if (string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
            return string.Equals(JsonHelper.GetOptionalString(root, "event_type"), "tls", StringComparison.OrdinalIgnoreCase);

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

        string? srcIp, dstIp, proto, nativeFlowId, version, sni, alpn, ja4, cipher;
        int? srcPort, dstPort;
        bool? resumed;
        bool echDetected;
        DateTimeOffset eventTime;

        if (isZeek)
        {
            nativeFlowId = JsonHelper.GetOptionalString(root, "uid");
            srcIp = JsonHelper.GetOptionalString(root, "id.orig_h");
            srcPort = JsonHelper.GetOptionalInt(root, "id.orig_p");
            dstIp = JsonHelper.GetOptionalString(root, "id.resp_h");
            dstPort = JsonHelper.GetOptionalInt(root, "id.resp_p");
            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "tcp").ToLowerInvariant();
            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "ts");
            version = JsonHelper.GetOptionalString(root, "version");
            sni = JsonHelper.GetOptionalString(root, "server_name");
            alpn = JsonHelper.GetOptionalString(root, "next_protocol");
            ja4 = JsonHelper.GetOptionalString(root, "ja4");
            cipher = JsonHelper.GetOptionalString(root, "cipher");
            resumed = JsonHelper.GetOptionalBool(root, "resumed");
            echDetected = JsonHelper.GetOptionalBool(root, "ech") ?? false;
        }
        else
        {
            nativeFlowId = root.TryGetProperty("flow_id", out var fid) ? fid.ToString() : null;
            srcIp = JsonHelper.GetOptionalString(root, "src_ip");
            srcPort = JsonHelper.GetOptionalInt(root, "src_port");
            dstIp = JsonHelper.GetOptionalString(root, "dest_ip");
            dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "tcp").ToLowerInvariant();
            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
            var tlsEl = root.GetProperty("tls");
            version = JsonHelper.GetOptionalString(tlsEl, "version");
            sni = JsonHelper.GetOptionalString(tlsEl, "sni");
            alpn = JsonHelper.GetOptionalString(tlsEl, "alpn");
            ja4 = JsonHelper.GetOptionalString(tlsEl, "ja4");
            cipher = JsonHelper.GetOptionalString(tlsEl, "cipher");
            resumed = JsonHelper.GetOptionalBool(tlsEl, "session_resumed");
            echDetected = JsonHelper.GetOptionalBool(tlsEl, "ech") ?? false;
        }

        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

        var missing = new Dictionary<string, MissingReason>();
        if (sni is null) missing["sni"] = echDetected ? MissingReason.encrypted_or_hidden : MissingReason.not_observed;
        if (alpn is null) missing["alpn"] = MissingReason.not_observed;
        if (ja4 is null) missing["ja4"] = MissingReason.not_observed;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = entry.NativeRecordId ?? $"{nativeFlowId ?? "tls"}:{eventTime.ToUnixTimeMilliseconds()}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.tls_observation);

        return new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.tls_observation,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(nativeFlowId, CommunityIdCalculator.Compute(srcIp, srcPort, dstIp, dstPort, proto, communityIdSeed), communityIdSeed, entry.ObservationPoint),
            new NetworkContext(proto, srcIp, srcPort, dstIp, dstPort, Direction.initiator_to_responder, true, new NetworkAccounting(null, null, null, null)),
            new TlsObservationPayload(version, sni, alpn, ja4, cipher, resumed),
            new ObservationQuality(false, false, null, null, missing),
            entry.RawRecordRef,
            entry.RawRecordHash
        );
    }
}