using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public sealed class SensorHealthAdapter : ISensorAdapter
{
    public bool CanHandle(NativeArchiveEntry entry)
    {
        var isSuricata = string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase);
        var isZeek = string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase);
        var isShipper = string.Equals(entry.SensorProduct, "anids-shipper", StringComparison.OrdinalIgnoreCase);

        if (!isSuricata && !isZeek && !isShipper)
            return false;

        using var doc = entry.ParsePayload();
        return CanHandle(entry, doc.RootElement);
    }

    public bool CanHandle(NativeArchiveEntry entry, JsonElement root)
    {
        var isSuricata = string.Equals(entry.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase);
        var isZeek = string.Equals(entry.SensorProduct, "zeek", StringComparison.OrdinalIgnoreCase);
        var isShipper = string.Equals(entry.SensorProduct, "anids-shipper", StringComparison.OrdinalIgnoreCase);

        if (!isSuricata && !isZeek && !isShipper)
            return false;

        if (root.ValueKind != JsonValueKind.Object)
            return false;

        if (isSuricata)
            return string.Equals(JsonHelper.GetOptionalString(root, "event_type"), "stats", StringComparison.OrdinalIgnoreCase);

        if (isZeek)
        {
            var logType = JsonHelper.GetOptionalString(root, "_log_type");
            if (logType is not null)
                return string.Equals(logType, "stats", StringComparison.OrdinalIgnoreCase);

            return IsUntaggedZeekStats(root);
        }

        return HasKnownShipperHealthField(root);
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
        if (root.ValueKind != JsonValueKind.Object)
            throw new FormatException("Sensor health payload must be a JSON object.");

        var eventTime = JsonHelper.GetOptionalTimestampUtc(root, "timestamp")
            ?? JsonHelper.GetRequiredTimestampUtc(root, "ts");
        var (observedTime, skewAdjusted, skewMs) = ClockSkewNormalizer.ResolveObservedTime(root, entry, eventTime);

        var (pktsDropped, capDrops) = ExtractDropCounters(entry.SensorProduct, root);
        var queueDepth = ReadStrictOptionalNonNegativeDouble(root, "queue_depth");
        var healthEpoch = JsonHelper.GetOptionalString(root, "sensor_health_epoch") ?? $"health-{eventTime.ToUnixTimeSeconds()}";

        var degraded = (pktsDropped > 0) || (capDrops > 0);
        var state = degraded ? "degraded" : (pktsDropped is null && capDrops is null ? "unknown" : "healthy");

        var missingReasons = new Dictionary<string, MissingReason>
        {
            ["packets"] = MissingReason.not_applicable,
            ["l4_payload_bytes"] = MissingReason.not_applicable
        };
        if (!pktsDropped.HasValue) missingReasons["packets_dropped"] = MissingReason.not_observed;
        if (!capDrops.HasValue) missingReasons["capture_drops"] = MissingReason.not_observed;

        var source = new SourceProvenance(
            entry.SensorId, entry.SensorEpoch, entry.SensorProduct,
            entry.SensorVersion, entry.SensorConfigHash, entry.ObservationPoint);

        var sourceRecordId = !string.IsNullOrWhiteSpace(entry.NativeRecordId)
            ? entry.NativeRecordId
            : $"{entry.SensorId}:health:{entry.RawRecordHash}";
        var eventId = CanonicalEvent.BuildRetrySafeEventId(source, sourceRecordId, EventType.sensor_health);

        return MissingReasonNormalizer.ApplySchemaDefaults(new CanonicalEvent(
            ContractVersions.CanonicalSchemaName,
            ContractVersions.CanonicalSchemaVersion,
            EventType.sensor_health,
            eventId,
            new EventIdentity(producerId, producerEpoch, sourceRecordId),
            source,
            new EventTimestamps(eventTime, observedTime, ingestTimeUtc.ToUniversalTime()),
            new CorrelationMetadata(null, null, communityIdSeed, entry.ObservationPoint),
            new NetworkContext("none", null, null, null, null, Direction.unknown, false, new NetworkAccounting(null, null, null, null)),
            new SensorHealthPayload(state, pktsDropped, capDrops, queueDepth, healthEpoch),
            new ObservationQuality(degraded, false, null, healthEpoch, missingReasons, skewAdjusted, skewMs),
            entry.RawRecordRef,
            entry.RawRecordHash
        ));
    }

    private static bool IsUntaggedZeekStats(JsonElement root)
    {
        if (root.TryGetProperty("uid", out _) ||
            root.TryGetProperty("id.orig_h", out _) ||
            root.TryGetProperty("conn_state", out _) ||
            root.TryGetProperty("query", out _) ||
            root.TryGetProperty("trans_id", out _) ||
            root.TryGetProperty("server_name", out _) ||
            root.TryGetProperty("ssl_history", out _) ||
            root.TryGetProperty("cipher", out _) ||
            root.TryGetProperty("established", out _))
        {
            return false;
        }

        if (root.TryGetProperty("pkts_proc", out _) ||
            root.TryGetProperty("pkts_dropped", out _) ||
            root.TryGetProperty("pkts_link", out _) ||
            root.TryGetProperty("pkts_recvd", out _) ||
            root.TryGetProperty("pkt_lag", out _) ||
            root.TryGetProperty("bytes_recv", out _) ||
            root.TryGetProperty("active_tcp_conns", out _) ||
            root.TryGetProperty("active_udp_conns", out _) ||
            root.TryGetProperty("active_icmp_conns", out _))
        {
            return true;
        }

        return root.TryGetProperty("peer", out _) && root.TryGetProperty("mem", out _);
    }

    private static bool HasKnownShipperHealthField(JsonElement root) =>
        root.TryGetProperty("packets_dropped", out _) ||
        root.TryGetProperty("pkt_drops", out _) ||
        root.TryGetProperty("capture_drops", out _) ||
        root.TryGetProperty("queue_depth", out _) ||
        root.TryGetProperty("sensor_health_epoch", out _);

    private static (long? PacketsDropped, long? CaptureDrops) ExtractDropCounters(string sensorProduct, JsonElement root)
    {
        if (string.Equals(sensorProduct, "suricata", StringComparison.OrdinalIgnoreCase))
        {
            long? nativeCapDrops = null;
            if (root.TryGetProperty("stats", out var statsEl) && statsEl.ValueKind != JsonValueKind.Null)
            {
                if (statsEl.ValueKind != JsonValueKind.Object)
                    throw new FormatException("Suricata stats property 'stats' must be a JSON object.");

                if (statsEl.TryGetProperty("capture", out var captureEl) && captureEl.ValueKind != JsonValueKind.Null)
                {
                    if (captureEl.ValueKind != JsonValueKind.Object)
                        throw new FormatException("Suricata stats property 'stats.capture' must be a JSON object.");

                    // Prefer kernel_drops; fall back to kernel_ifdrops only when kernel_drops is absent.
                    // Never sum the two counters; if kernel_drops is malformed, throw without falling back.
                    var kernelDrops = ReadStrictOptionalNonNegativeLong(captureEl, "kernel_drops");
                    nativeCapDrops = kernelDrops.HasValue
                        ? kernelDrops
                        : ReadStrictOptionalNonNegativeLong(captureEl, "kernel_ifdrops");
                }
            }

            var flatPkts = ReadStrictOptionalNonNegativeLong(root, "packets_dropped")
                ?? ReadStrictOptionalNonNegativeLong(root, "pkt_drops");
            var flatCap = ReadStrictOptionalNonNegativeLong(root, "capture_drops");

            return (flatPkts, nativeCapDrops ?? flatCap);
        }

        if (string.Equals(sensorProduct, "zeek", StringComparison.OrdinalIgnoreCase))
        {
            var nativePkts = ReadStrictOptionalNonNegativeLong(root, "pkts_dropped");
            var flatPkts = ReadStrictOptionalNonNegativeLong(root, "packets_dropped")
                ?? ReadStrictOptionalNonNegativeLong(root, "pkt_drops");
            var flatCap = ReadStrictOptionalNonNegativeLong(root, "capture_drops");

            return (nativePkts ?? flatPkts, flatCap);
        }

        var shipperPkts = ReadStrictOptionalNonNegativeLong(root, "packets_dropped")
            ?? ReadStrictOptionalNonNegativeLong(root, "pkt_drops");
        var shipperCap = ReadStrictOptionalNonNegativeLong(root, "capture_drops");
        return (shipperPkts, shipperCap);
    }

    private static long? ReadStrictOptionalNonNegativeLong(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null)
            return null;

        if (el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out var value) || value < 0)
            throw new FormatException($"Sensor health counter '{name}' must be a non-negative 64-bit integer.");

        return value;
    }

    private static double? ReadStrictOptionalNonNegativeDouble(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var el) || el.ValueKind == JsonValueKind.Null)
            return null;

        if (el.ValueKind != JsonValueKind.Number || !el.TryGetDouble(out var value) || !double.IsFinite(value) || value < 0)
            throw new FormatException($"Sensor health metric '{name}' must be a finite non-negative number.");

        return value;
    }
}