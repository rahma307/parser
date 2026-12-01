using System.Globalization;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Interchange;

/// <summary>
/// Maps CanonicalEvent to OCSF v1.3.0 (ContractVersions.OcsfVersion). Only standard OCSF 1.3.0
/// attributes go into standard objects; A-NIDS-specific facts (initiator direction, community ID,
/// lifecycle, quality, unsupported TLS extensions, raw reference) are preserved under the standard
/// OCSF "unmapped" object. Sensor health telemetry is excluded from OCSF Network Activity and
/// remains available in Canonical, ECS, and OpenTelemetry exports.
/// </summary>
public static class OcsfMapper
{
    public static bool TryToOcsfRecord(CanonicalEvent ev, out Dictionary<string, object?>? record)
    {
        ArgumentNullException.ThrowIfNull(ev);

        if (ev.EventType == EventType.sensor_health || ev.Payload is SensorHealthPayload)
        {
            record = null;
            return false;
        }

        record = BuildOcsfRecord(ev);
        return true;
    }

    public static Dictionary<string, object?> ToOcsfRecord(CanonicalEvent ev)
    {
        if (!TryToOcsfRecord(ev, out var record) || record is null)
        {
            throw new NotSupportedException(
                "sensor_health events are not mapped to OCSF Network Activity (4001); export them via Canonical, ECS, or OpenTelemetry.");
        }

        return record;
    }

    private static Dictionary<string, object?> BuildOcsfRecord(CanonicalEvent ev)
    {
        var (categoryUid, classUid, className, activityId) = ResolveClass(ev);
        var severityId = ResolveSeverityId(ev);

        var srcEndpoint = new Dictionary<string, object?> { ["ip"] = ev.Network.SrcIp, ["port"] = ev.Network.SrcPort };
        var dstEndpoint = new Dictionary<string, object?> { ["ip"] = ev.Network.DstIp, ["port"] = ev.Network.DstPort };
        var connectionInfo = new Dictionary<string, object?>
        {
            ["protocol_name"] = ev.Network.IpProtocol,
            ["direction_id"] = 0 // OCSF 1.3.0 Unknown: canonical initiator/responder != OCSF inbound/outbound
        };

        var extension = new Dictionary<string, object?>
        {
            ["canonical_schema_version"] = ev.SchemaVersion,
            ["event_type"] = ev.EventType.ToString(),
            ["community_uid"] = ev.Correlation.CommunityId,
            ["direction"] = ev.Network.Direction.ToString(),
            ["initiator_known"] = ev.Network.InitiatorKnown,
            ["capture_degraded"] = ev.Quality.CaptureDegraded,
            ["clock_skew_adjusted"] = ev.Quality.ClockSkewAdjusted,
            ["clock_skew_ms"] = ev.Quality.ClockSkewMilliseconds,
            ["missing_reasons"] = ev.Quality.MissingReasons,
            ["raw_record_ref"] = ev.RawRecordRef,
            ["raw_record_hash"] = ev.RawRecordHash
        };

        var unmapped = new Dictionary<string, object?>
        {
            ["anids_extension"] = extension
        };

        var vendorName = ResolveVendorName(ev.Source.SensorProduct);

        var record = new Dictionary<string, object?>
        {
            ["metadata"] = new Dictionary<string, object?>
            {
                ["version"] = ContractVersions.OcsfVersion,
                ["product"] = new Dictionary<string, object?>
                {
                    ["name"] = ev.Source.SensorProduct,
                    ["vendor_name"] = vendorName,
                    ["version"] = ev.Source.SensorVersion
                },
                ["uid"] = ev.EventId,
                ["original_time"] = ev.Time.EventTime.ToString("O")
            },
            ["category_uid"] = categoryUid,
            ["class_uid"] = classUid,
            ["class_name"] = className,
            ["activity_id"] = activityId,
            ["type_uid"] = classUid * 100 + activityId,
            ["severity_id"] = severityId,
            ["time"] = ev.Time.EventTime.ToUnixTimeMilliseconds(),
            ["unmapped"] = unmapped
        };

        if (ev.Payload is SignatureAlertPayload alert)
        {
            var analytic = new Dictionary<string, object?>
            {
                ["uid"] = alert.SignatureId?.ToString(CultureInfo.InvariantCulture),
                ["name"] = alert.Signature,
                ["type_id"] = 1 // Rule
            };
            if (alert.Revision.HasValue)
                analytic["version"] = alert.Revision.Value.ToString(CultureInfo.InvariantCulture);

            record["finding_info"] = new Dictionary<string, object?>
            {
                ["uid"] = ev.EventId,
                ["title"] = alert.Signature,
                ["types"] = alert.Category is null ? Array.Empty<string>() : new[] { alert.Category },
                ["analytic"] = analytic
            };
            record["evidences"] = new[]
            {
                new Dictionary<string, object?>
                {
                    ["src_endpoint"] = srcEndpoint,
                    ["dst_endpoint"] = dstEndpoint,
                    ["connection_info"] = connectionInfo
                }
            };
            extension["native_severity"] = alert.Severity;
        }
        else
        {
            record["src_endpoint"] = srcEndpoint;
            record["dst_endpoint"] = dstEndpoint;
            record["connection_info"] = connectionInfo;
        }

        switch (ev.Payload)
        {
            case FlowSnapshotPayload snap:
                extension["flow_stage"] = snap.Stage.ToString();
                extension["checkpoint_name"] = snap.CheckpointName;
                extension["snapshot_sequence"] = snap.SnapshotSequence;
                extension["is_final"] = snap.IsFinal;
                PopulateFlowTrafficAndTiming(
                    record,
                    ev.Network.Accounting,
                    snap.FlowStartTime,
                    snap.LastSeenTime,
                    snap.LastSeenTime >= snap.FlowStartTime
                        ? (snap.LastSeenTime - snap.FlowStartTime).TotalSeconds
                        : null);
                break;

            case FlowSummaryPayload summary:
                PopulateFlowTrafficAndTiming(
                    record,
                    ev.Network.Accounting,
                    summary.FlowStartTime,
                    summary.FlowEndTime,
                    summary.DurationSeconds);
                break;

            case DnsTransactionPayload dns:
                record["query"] = new Dictionary<string, object?>
                {
                    ["hostname"] = dns.QueryName,
                    ["type"] = dns.QueryType
                };
                if (!string.IsNullOrWhiteSpace(dns.ResponseCode))
                    record["rcode"] = dns.ResponseCode;
                if (dns.AnswerDetails is { Count: > 0 })
                {
                    record["answers"] = dns.AnswerDetails.Select(a => new Dictionary<string, object?>
                    {
                        ["rdata"] = a.Data,
                        ["type"] = a.RecordType,
                        ["ttl"] = a.Ttl
                    }).ToArray();
                }
                else if (dns.Answers is { Count: > 0 })
                {
                    record["answers"] = dns.Answers.Select(rdata => new Dictionary<string, object?>
                    {
                        ["rdata"] = rdata
                    }).ToArray();
                }
                break;

            case TlsObservationPayload tls:
                var tlsObj = new Dictionary<string, object?>
                {
                    ["version"] = string.IsNullOrWhiteSpace(tls.Version) ? "Unknown" : tls.Version
                };
                if (!string.IsNullOrWhiteSpace(tls.Sni))
                    tlsObj["sni"] = tls.Sni;
                if (!string.IsNullOrWhiteSpace(tls.CipherSuite))
                    tlsObj["cipher"] = tls.CipherSuite;
                record["tls"] = tlsObj;

                unmapped["tls"] = new Dictionary<string, object?>
                {
                    ["alpn"] = tls.Alpn,
                    ["ja4"] = tls.Ja4,
                    ["resumed"] = tls.Resumed
                };
                break;
        }

        return record;
    }

    private static void PopulateFlowTrafficAndTiming(
        Dictionary<string, object?> record,
        NetworkAccounting acc,
        DateTimeOffset? startUtc,
        DateTimeOffset? endUtc,
        double? durationSeconds)
    {
        var traffic = new Dictionary<string, object?>();
        if (acc.Packets.HasValue)
            traffic["packets"] = acc.Packets.Value;

        // OCSF network_traffic.bytes represents total network bytes (L3 preferred, WireBytes fallback; never L4 payload alone).
        var totalBytes = acc.L3Bytes ?? acc.WireBytes;
        if (totalBytes.HasValue)
            traffic["bytes"] = totalBytes.Value;

        if (traffic.Count > 0)
            record["traffic"] = traffic;

        if (startUtc.HasValue)
            record["start_time"] = startUtc.Value.ToUnixTimeMilliseconds();
        if (endUtc.HasValue)
            record["end_time"] = endUtc.Value.ToUnixTimeMilliseconds();
        if (durationSeconds.HasValue && durationSeconds.Value >= 0)
            record["duration"] = (long)Math.Round(durationSeconds.Value * 1000.0);
    }

    private static (int CategoryUid, int ClassUid, string ClassName, int ActivityId) ResolveClass(CanonicalEvent ev) =>
        ev.EventType switch
        {
            EventType.signature_alert => (2, 2004, "Detection Finding", 1), // Create
            EventType.dns_transaction => (4, 4003, "DNS Activity", ev.Payload is DnsTransactionPayload dns &&
                (!string.IsNullOrWhiteSpace(dns.ResponseCode) || dns.Answers.Count > 0 || dns.AnswerDetails is { Count: > 0 })
                    ? 2 // Response
                    : 1), // Query
            EventType.flow_snapshot or EventType.flow_summary => (4, 4001, "Network Activity", 6), // Traffic
            _ => (4, 4001, "Network Activity", 0) // Unknown
        };

    private static int ResolveSeverityId(CanonicalEvent ev) =>
        ev.Payload switch
        {
            SignatureAlertPayload alert => MapSuricataSeverity(alert.Severity),
            _ => 1 // Informational
        };

    private static int MapSuricataSeverity(int? severity) => severity switch
    {
        1 => 4, // High
        2 => 3, // Medium
        3 => 2, // Low
        _ => 0  // Unknown
    };

    private static string ResolveVendorName(string? sensorProduct)
    {
        if (string.IsNullOrWhiteSpace(sensorProduct))
        {
            return "A-NIDS";
        }

        var trimmed = sensorProduct.Trim();
        if (trimmed.Equals("zeek", StringComparison.OrdinalIgnoreCase))
        {
            return "Zeek";
        }

        if (trimmed.Equals("suricata", StringComparison.OrdinalIgnoreCase))
        {
            return "OISF";
        }

        return sensorProduct;
    }
}
