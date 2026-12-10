using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

/// <summary>
/// Strict IPv4 and RFC 5952 IPv6 address validator and canonicalizer.
/// Rejects non-dotted numeric IPv4 forms (e.g. "12345"), octal/leading-zero octets, and arbitrary strings;
/// strips link-local IPv6 zone suffixes (%iface), collapses IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4,
/// and emits compressed lowercase RFC 5952 IPv6 text so host entity keys never fragment.
/// IMPORTANT: Output formatting is part of the deterministic EventId contract (e.g. EndpointTelemetryAdapter)
/// and StatefulFeatureEngine entity keys; any future change to normalization rules requires an ID version bump.
/// </summary>
public static class IpAddressNormalizer
{
    public static bool TryNormalizeStrict(string? raw, out string? canonical)
    {
        canonical = null;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var trimmed = raw.Trim();
        if (trimmed.Contains(':'))
        {
            var addrPart = trimmed;
            var percentIdx = trimmed.IndexOf('%');
            if (percentIdx >= 0)
            {
                if (percentIdx == 0 || percentIdx == trimmed.Length - 1)
                    return false;

                var zone = trimmed[(percentIdx + 1)..];
                if (zone.Contains('%') || zone.Any(char.IsWhiteSpace))
                    return false;

                addrPart = trimmed[..percentIdx];
            }

            if (!IPAddress.TryParse(addrPart, out var ipv6) || ipv6.AddressFamily != AddressFamily.InterNetworkV6)
                return false;

            if (ipv6.IsIPv4MappedToIPv6)
            {
                canonical = ipv6.MapToIPv4().ToString();
                return true;
            }

            // Strip ScopeId on link-local addresses and format per RFC 5952 lowercase compressed notation.
            var cleanV6 = new IPAddress(ipv6.GetAddressBytes());
            canonical = cleanV6.ToString().ToLowerInvariant();
            return true;
        }

        // Strict dotted-quad decimal IPv4 (rejects single-integer POSIX inet_aton like "12345" and octal leading zeros).
        var parts = trimmed.Split('.');
        if (parts.Length != 4)
            return false;

        Span<byte> octets = stackalloc byte[4];
        for (var i = 0; i < 4; i++)
        {
            var part = parts[i];
            if (part.Length is < 1 or > 3)
                return false;

            if (part.Length > 1 && part[0] == '0')
                return false;

            foreach (var ch in part)
            {
                if (ch is < '0' or > '9')
                    return false;
            }

            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var b))
                return false;

            octets[i] = b;
        }

        canonical = string.Create(
            CultureInfo.InvariantCulture,
            $"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}");
        return true;
    }

    public static string? NormalizeOptionalOrThrow(string? raw, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        if (!TryNormalizeStrict(raw, out var canonical))
            throw new FormatException($"Invalid IP address in '{fieldName}': '{raw}'.");

        return canonical;
    }

    public static string NormalizeRequiredOrThrow(string? raw, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(raw))
            throw new FormatException($"Required IP address '{fieldName}' is missing or empty.");

        if (!TryNormalizeStrict(raw, out var canonical) || canonical is null)
            throw new FormatException($"Invalid IP address in '{fieldName}': '{raw}'.");

        return canonical;
    }
}

/// <summary>
/// Resolves canonical <c>ObservedTime</c> with bounded sensor clock-skew tolerance when a sensor omits
/// explicit <c>observed_time</c>, emitting explicit quality telemetry (<c>ClockSkewAdjusted</c>) rather than
/// silently rewriting timestamps or falsely quarantining sensors that are milliseconds ahead of NTP.
/// </summary>
internal static class ClockSkewNormalizer
{
    public static readonly TimeSpan DefaultMaxSensorClockSkew = TimeSpan.FromSeconds(5);

    public static (DateTimeOffset ObservedTimeUtc, bool ClockSkewAdjusted, double? ClockSkewMs) ResolveObservedTime(
        JsonElement root,
        NativeArchiveEntry entry,
        DateTimeOffset eventTimeUtc,
        TimeSpan? maxSensorClockSkew = null)
    {
        var explicitObserved = JsonHelper.GetOptionalTimestampUtc(root, "observed_time");
        if (explicitObserved.HasValue)
            return (explicitObserved.Value, false, null);

        var archivedUtc = entry.ArchivedAtUtc.ToUniversalTime();
        var evUtc = eventTimeUtc.ToUniversalTime();
        if (evUtc <= archivedUtc)
            return (archivedUtc, false, null);

        var ahead = evUtc - archivedUtc;
        var allowance = maxSensorClockSkew ?? DefaultMaxSensorClockSkew;
        if (ahead <= allowance)
            return (evUtc, true, Math.Round(ahead.TotalMilliseconds, 3));

        // Exceeds allowed skew bound: preserve archivedUtc so ContractValidator quarantines severe clock corruption.
        return (archivedUtc, false, null);
    }
}

/// <summary>
/// Canonicalizes DNS query names and TLS SNI hostnames per RFC 4343 (ASCII case-insensitivity)
/// and RFC 6066 (no trailing root dot), while preserving an explicit DNS root query (".").
/// </summary>
public static class HostnameNormalizer
{
    public static string? Normalize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var trimmed = raw.Trim();
        if (trimmed == ".")
            return ".";

        var withoutTrailingDots = trimmed.TrimEnd('.');
        if (withoutTrailingDots.Length == 0)
            return ".";

        var chars = withoutTrailingDots.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            if (chars[i] is >= 'A' and <= 'Z')
                chars[i] = (char)(chars[i] + ('a' - 'A'));
        }

        return new string(chars);
    }
}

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
        var captureDegraded = ev.Quality.CaptureDegraded;

        // WireBytes < L3/L4 is only possible on non-truncated captures when source wire accounting is inconsistent.
        if (!ev.Quality.Truncated)
        {
            if (acc.WireBytes.HasValue &&
                ((acc.L3Bytes.HasValue && acc.WireBytes.Value < acc.L3Bytes.Value) ||
                 (acc.L4PayloadBytes.HasValue && acc.WireBytes.Value < acc.L4PayloadBytes.Value)))
            {
                acc = acc with { WireBytes = null };
                reasons["wire_bytes"] = MissingReason.inconsistent_source;
            }

            if (acc.OrigWireBytes.HasValue &&
                ((acc.OrigL3Bytes.HasValue && acc.OrigWireBytes.Value < acc.OrigL3Bytes.Value) ||
                 (acc.OrigL4PayloadBytes.HasValue && acc.OrigWireBytes.Value < acc.OrigL4PayloadBytes.Value)))
            {
                acc = acc with { OrigWireBytes = null };
                reasons["orig_wire_bytes"] = MissingReason.inconsistent_source;
            }

            if (acc.RespWireBytes.HasValue &&
                ((acc.RespL3Bytes.HasValue && acc.RespWireBytes.Value < acc.RespL3Bytes.Value) ||
                 (acc.RespL4PayloadBytes.HasValue && acc.RespWireBytes.Value < acc.RespL4PayloadBytes.Value)))
            {
                acc = acc with { RespWireBytes = null };
                reasons["resp_wire_bytes"] = MissingReason.inconsistent_source;
            }
        }

        // NET-01: When L3Bytes < L4PayloadBytes (even on truncated captures), L3Bytes reflects observed IP wire length
        // whereas L4PayloadBytes can be inflated by TCP sequence gaps (missed_bytes > 0) or checksum offload anomalies.
        // Preserve L3Bytes, nullify L4PayloadBytes, and distinguish missed_bytes > 0 vs missed_bytes == 0/null.
        if (acc.L3Bytes.HasValue &&
            acc.L4PayloadBytes.HasValue &&
            acc.L3Bytes.Value < acc.L4PayloadBytes.Value)
        {
            acc = acc with { L4PayloadBytes = null };
            if (ev.Quality.MissedBytes > 0)
            {
                reasons["l4_payload_bytes"] = MissingReason.inconsistent_source;
                captureDegraded = true;
            }
            else
            {
                reasons["l4_payload_bytes"] = MissingReason.inconsistent_source_no_capture_loss;
            }
        }

        if (acc.OrigL3Bytes.HasValue &&
            acc.OrigL4PayloadBytes.HasValue &&
            acc.OrigL3Bytes.Value < acc.OrigL4PayloadBytes.Value)
        {
            acc = acc with { OrigL4PayloadBytes = null };
            if (ev.Quality.MissedBytes > 0)
            {
                reasons["orig_l4_payload_bytes"] = MissingReason.inconsistent_source;
                captureDegraded = true;
            }
            else
            {
                reasons["orig_l4_payload_bytes"] = MissingReason.inconsistent_source_no_capture_loss;
            }
        }

        if (acc.RespL3Bytes.HasValue &&
            acc.RespL4PayloadBytes.HasValue &&
            acc.RespL3Bytes.Value < acc.RespL4PayloadBytes.Value)
        {
            acc = acc with { RespL4PayloadBytes = null };
            if (ev.Quality.MissedBytes > 0)
            {
                reasons["resp_l4_payload_bytes"] = MissingReason.inconsistent_source;
                captureDegraded = true;
            }
            else
            {
                reasons["resp_l4_payload_bytes"] = MissingReason.inconsistent_source_no_capture_loss;
            }
        }

        var defaultAccountingReason = ev.EventType is EventType.flow_summary or EventType.flow_snapshot
            ? MissingReason.not_observed
            : MissingReason.not_applicable;

        EnsureAccountingReason(reasons, "packets", acc.Packets.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "l3_bytes", acc.L3Bytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "l4_payload_bytes", acc.L4PayloadBytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "wire_bytes", acc.WireBytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "orig_packets", acc.OrigPackets.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "resp_packets", acc.RespPackets.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "orig_l3_bytes", acc.OrigL3Bytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "resp_l3_bytes", acc.RespL3Bytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "orig_l4_payload_bytes", acc.OrigL4PayloadBytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "resp_l4_payload_bytes", acc.RespL4PayloadBytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "orig_wire_bytes", acc.OrigWireBytes.HasValue, defaultAccountingReason);
        EnsureAccountingReason(reasons, "resp_wire_bytes", acc.RespWireBytes.HasValue, defaultAccountingReason);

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
            Quality = ev.Quality with { CaptureDegraded = captureDegraded, MissingReasons = reasons }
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
