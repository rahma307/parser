using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Adapters;

internal static class AppProtocolNormalizer
{
    public static string? Normalize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var normalized = raw.Trim().ToLowerInvariant();
        return normalized switch
        {
            "ssl" => "tls",
            _ => normalized
        };
    }
}

internal static class MissingReasonNormalizer
{
    public static CanonicalEvent ApplySchemaDefaults(CanonicalEvent ev)
    {
        var reasons = new Dictionary<string, MissingReason>(ev.Quality.MissingReasons, StringComparer.Ordinal);
        var acc = ev.Network.Accounting;

        // Option B (Finding 3): For non-truncated captures, degrade inconsistent layer byte counts to null
        // with MissingReason.inconsistent_source so unreliable numbers never leak into exporters or features.
        if (!ev.Quality.Truncated)
        {
            if (acc.WireBytes.HasValue &&
                ((acc.L3Bytes.HasValue && acc.WireBytes.Value < acc.L3Bytes.Value) ||
                 (acc.L4PayloadBytes.HasValue && acc.WireBytes.Value < acc.L4PayloadBytes.Value)))
            {
                acc = acc with { WireBytes = null };
                reasons["wire_bytes"] = MissingReason.inconsistent_source;
            }

            if (acc.L3Bytes.HasValue &&
                acc.L4PayloadBytes.HasValue &&
                acc.L3Bytes.Value < acc.L4PayloadBytes.Value)
            {
                acc = acc with { L3Bytes = null };
                reasons["l3_bytes"] = MissingReason.inconsistent_source;
            }
        }

        var defaultAccountingReason = ev.EventType is EventType.flow_summary or EventType.flow_snapshot
            ? MissingReason.not_observed
            : MissingReason.not_applicable;

        EnsureAccountingReason(reasons, "packets", acc.Packets.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "l3_bytes", acc.L3Bytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "l4_payload_bytes", acc.L4PayloadBytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "wire_bytes", acc.WireBytes.HasValue, defaultAccountingReason);

        switch (ev.Payload)
        {
            case DnsTransactionPayload:
                // DNS transactions do not carry TLS fields; avoid emitting irrelevant sni/ja4 keys.
                reasons.Remove("sni");
                reasons.Remove("ja4");
                break;

            case TlsObservationPayload tls:
                // Suricata EVE tls omits cipher/session_resumed in default configs (source_omitted);
                // Zeek ssl.log normally emits them on completed handshakes, so absence indicates not_observed.
                var tlsAbsentReason = string.Equals(ev.Source.SensorProduct, "suricata", StringComparison.OrdinalIgnoreCase)
                    ? MissingReason.source_omitted
                    : MissingReason.not_observed;

                if (string.IsNullOrWhiteSpace(tls.CipherSuite))
                    reasons.TryAdd("cipher_suite", tlsAbsentReason);
                if (!tls.Resumed.HasValue)
                    reasons.TryAdd("resumed", tlsAbsentReason);
                break;
        }

        return ev with
        {
            Network = ev.Network with { Accounting = acc },
            Quality = ev.Quality with { MissingReasons = reasons }
        };
    }

    private static void EnsureAccountingReason(
        Dictionary<string, MissingReason> reasons,
        string key,
        bool isPresent,
        MissingReason defaultReason)
    {
        if (isPresent)
            reasons.Remove(key);
        else
            reasons.TryAdd(key, defaultReason);
    }
}
