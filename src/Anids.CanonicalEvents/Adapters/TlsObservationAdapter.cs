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
            version = NormalizeTlsVersion(JsonHelper.GetOptionalString(root, "version"));
            sni = JsonHelper.GetOptionalString(root, "server_name");
            alpn = ReadAlpn(root, "next_protocol") ?? ReadAlpn(root, "alpn");
            ja4 = JsonHelper.GetOptionalString(root, "ja4");
            cipher = JsonHelper.GetOptionalString(root, "cipher");
            resumed = JsonHelper.GetOptionalBool(root, "resumed");
            echDetected = DetectEch(root);
        }
        else
        {
            if (!root.TryGetProperty("tls", out var tlsEl) || tlsEl.ValueKind != JsonValueKind.Object)
                throw new FormatException("Suricata TLS event is missing a valid 'tls' object.");

            nativeFlowId = root.TryGetProperty("flow_id", out var fid) ? fid.ToString() : null;
            srcIp = JsonHelper.GetOptionalString(root, "src_ip");
            srcPort = JsonHelper.GetOptionalInt(root, "src_port");
            dstIp = JsonHelper.GetOptionalString(root, "dest_ip");
            dstPort = JsonHelper.GetOptionalInt(root, "dest_port");
            proto = (JsonHelper.GetOptionalString(root, "proto") ?? "tcp").ToLowerInvariant();
            eventTime = JsonHelper.GetRequiredTimestampUtc(root, "timestamp");
            version = NormalizeTlsVersion(JsonHelper.GetOptionalString(tlsEl, "version"));
            sni = JsonHelper.GetOptionalString(tlsEl, "sni");
            alpn = ReadAlpn(tlsEl, "alpn") ?? ReadAlpn(tlsEl, "server_alpn") ?? ReadAlpn(tlsEl, "client_alpn");
            ja4 = JsonHelper.GetOptionalString(tlsEl, "ja4");
            cipher = JsonHelper.GetOptionalString(tlsEl, "cipher");
            resumed = JsonHelper.GetOptionalBool(tlsEl, "session_resumed");
            echDetected = DetectEch(tlsEl);
        }

        var observedTime = JsonHelper.GetOptionalTimestampUtc(root, "observed_time") ?? entry.ArchivedAtUtc.ToUniversalTime();

        var missing = new Dictionary<string, MissingReason>();
        if (sni is null) missing["sni"] = echDetected ? MissingReason.encrypted_or_hidden : MissingReason.not_observed;
        if (alpn is null) missing["alpn"] = MissingReason.not_observed;
        if (ja4 is null) missing["ja4"] = MissingReason.not_observed;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = !string.IsNullOrWhiteSpace(entry.NativeRecordId)
            ? entry.NativeRecordId
            : $"{nativeFlowId ?? "tls"}:{entry.RawRecordHash}";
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

    private static string? NormalizeTlsVersion(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var trimmed = raw.Trim();
        var compact = trimmed.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();

        return compact switch
        {
            "TLSV13" or "TLSV1.3" or "TLS1.3" or "TLS13" => "TLS 1.3",
            "TLSV12" or "TLSV1.2" or "TLS1.2" or "TLS12" => "TLS 1.2",
            "TLSV11" or "TLSV1.1" or "TLS1.1" or "TLS11" => "TLS 1.1",
            "TLSV10" or "TLSV1.0" or "TLS1.0" or "TLS10" or "TLSV1" => "TLS 1.0",
            "SSLV3" or "SSL3.0" or "SSL3" => "SSL 3.0",
            "SSLV2" or "SSL2.0" or "SSL2" => "SSL 2.0",
            "DTLSV13" or "DTLS1.3" => "DTLS 1.3",
            "DTLSV12" or "DTLS1.2" => "DTLS 1.2",
            "DTLSV10" or "DTLS1.0" => "DTLS 1.0",
            _ => trimmed
        };
    }

    private static string? ReadAlpn(JsonElement obj, string propertyName)
    {
        if (!obj.TryGetProperty(propertyName, out var el) || el.ValueKind == JsonValueKind.Null)
            return null;

        if (el.ValueKind == JsonValueKind.String)
        {
            var s = el.GetString();
            return string.IsNullOrWhiteSpace(s) ? null : s.Trim();
        }

        if (el.ValueKind == JsonValueKind.Array)
        {
            var items = new List<string>();
            foreach (var item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String &&
                    item.GetString() is { } s &&
                    !string.IsNullOrWhiteSpace(s))
                {
                    items.Add(s.Trim());
                }
            }

            return items.Count > 0 ? string.Join(",", items) : null;
        }

        return null;
    }

    private static bool DetectEch(JsonElement obj)
    {
        if (JsonHelper.GetOptionalBool(obj, "ech") == true ||
            JsonHelper.GetOptionalBool(obj, "encrypted_client_hello") == true)
        {
            return true;
        }

        if (obj.TryGetProperty("ech", out var echEl) &&
            (echEl.ValueKind == JsonValueKind.Object ||
             (echEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(echEl.GetString()))))
        {
            return true;
        }

        if (obj.TryGetProperty("ech_outer_sni", out var outerSni) &&
            outerSni.ValueKind == JsonValueKind.String &&
            !string.IsNullOrWhiteSpace(outerSni.GetString()))
        {
            return true;
        }

        // RFC 9460 / draft-ietf-tls-esni ECH extension code point = 65037 (0xfe0d).
        foreach (var extProp in new[] { "extensions", "client_extensions" })
        {
            if (obj.TryGetProperty(extProp, out var extEl) && extEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in extEl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Number && item.TryGetInt32(out var code) && code == 65037)
                        return true;
                    if (item.ValueKind == JsonValueKind.String &&
                        (string.Equals(item.GetString(), "65037", StringComparison.Ordinal) ||
                         string.Equals(item.GetString(), "fe0d", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(item.GetString(), "encrypted_client_hello", StringComparison.OrdinalIgnoreCase)))
                        return true;
                }
            }
        }

        return false;
    }
}