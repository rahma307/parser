using System.Globalization;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Interchange;

/// <summary>
/// Maps CanonicalEvent to Elastic Common Schema (ECS), preserving the distinction between
/// @timestamp (event_time), event.created (observed_time), and event.ingested (ingest_time).
/// ECS semantics are respected: network.bytes is TOTAL bytes (L3) and is omitted when unknown;
/// network.direction is omitted because the canonical direction (initiator/responder) is not an
/// ECS value. Payload fields map to standard ECS objects (rule.*, dns.*, tls.*, process.*, host.*),
/// and A-NIDS-specific accounting/provenance live in the explicit "anids" extension.
/// </summary>
public static class EcsMapper
{
    public static Dictionary<string, object?> ToEcsDocument(CanonicalEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);

        var acc = ev.Network.Accounting;

        var network = new Dictionary<string, object?>
        {
            ["transport"] = ev.Network.IpProtocol,
            ["community_id"] = ev.Correlation.CommunityId
        };
        if (acc.Packets.HasValue) network["packets"] = acc.Packets.Value;
        if (acc.L3Bytes.HasValue) network["bytes"] = acc.L3Bytes.Value; // never L4 payload or wire bytes: ECS bytes = L3 total

        var eventObj = new Dictionary<string, object?>
        {
            ["id"] = ev.EventId,
            ["kind"] = ev.EventType == EventType.signature_alert ? "alert" : "event",
            ["category"] = ResolveEventCategories(ev.EventType),
            ["type"] = ResolveEventTypes(ev.EventType),
            ["action"] = ResolveEventAction(ev),
            ["dataset"] = ResolveEventDataset(ev),
            ["created"] = ev.Time.ObservedTime.ToString("O"),
            ["ingested"] = ev.Time.IngestTime.ToString("O")
        };

        var anids = new Dictionary<string, object?>
        {
            ["schema_version"] = ev.SchemaVersion,
            ["event_type"] = ev.EventType.ToString(),
            ["observation_point"] = ev.Source.ObservationPoint,
            ["direction"] = ev.Network.Direction.ToString(),
            ["initiator_known"] = ev.Network.InitiatorKnown,
            ["capture_degraded"] = ev.Quality.CaptureDegraded,
            ["clock_skew_adjusted"] = ev.Quality.ClockSkewAdjusted,
            ["clock_skew_ms"] = ev.Quality.ClockSkewMilliseconds,
            ["missing_reasons"] = ev.Quality.MissingReasons,
            ["raw_record_ref"] = ev.RawRecordRef,
            ["raw_record_hash"] = ev.RawRecordHash,
            ["l3_bytes"] = acc.L3Bytes,
            ["l4_payload_bytes"] = acc.L4PayloadBytes,
            ["wire_bytes"] = acc.WireBytes
        };

        var doc = new Dictionary<string, object?>
        {
            ["@timestamp"] = ev.Time.EventTime.ToString("O"),
            ["ecs"] = new Dictionary<string, object?> { ["version"] = ContractVersions.EcsVersion },
            ["event"] = eventObj,
            ["observer"] = new Dictionary<string, object?>
            {
                ["name"] = ev.Source.SensorId,
                ["product"] = ev.Source.SensorProduct,
                ["version"] = ev.Source.SensorVersion
            },
            ["source"] = new Dictionary<string, object?> { ["ip"] = ev.Network.SrcIp, ["port"] = ev.Network.SrcPort },
            ["destination"] = new Dictionary<string, object?> { ["ip"] = ev.Network.DstIp, ["port"] = ev.Network.DstPort },
            ["network"] = network,
            ["anids"] = anids
        };

        switch (ev.Payload)
        {
            case SignatureAlertPayload alert:
                var rule = new Dictionary<string, object?>
                {
                    ["id"] = alert.SignatureId?.ToString(CultureInfo.InvariantCulture),
                    ["name"] = alert.Signature,
                    ["category"] = alert.Category
                };
                if (alert.Revision.HasValue)
                    rule["version"] = alert.Revision.Value.ToString(CultureInfo.InvariantCulture);
                doc["rule"] = rule;
                if (alert.Severity.HasValue)
                    eventObj["severity"] = alert.Severity.Value;
                if (!string.IsNullOrWhiteSpace(alert.AppProtocol))
                    network["protocol"] = alert.AppProtocol;
                break;

            case DnsTransactionPayload dns:
                var dnsObj = new Dictionary<string, object?>
                {
                    ["question"] = new Dictionary<string, object?>
                    {
                        ["name"] = dns.QueryName,
                        ["type"] = dns.QueryType
                    },
                    ["response_code"] = dns.ResponseCode
                };
                if (dns.TransactionId.HasValue)
                    dnsObj["id"] = dns.TransactionId.Value.ToString(CultureInfo.InvariantCulture);
                if (dns.AnswerDetails is { Count: > 0 })
                {
                    dnsObj["answers"] = dns.AnswerDetails.Select(a => new Dictionary<string, object?>
                    {
                        ["name"] = a.RecordName,
                        ["type"] = a.RecordType,
                        ["ttl"] = a.Ttl,
                        ["data"] = a.Data
                    }).ToArray();
                }
                else if (dns.Answers is { Count: > 0 })
                {
                    dnsObj["answers"] = dns.Answers.Select(rdata => new Dictionary<string, object?>
                    {
                        ["data"] = rdata
                    }).ToArray();
                }
                doc["dns"] = dnsObj;
                network["protocol"] = "dns";
                break;

            case TlsObservationPayload tls:
                var tlsClient = new Dictionary<string, object?>
                {
                    ["server_name"] = tls.Sni
                };
                doc["tls"] = new Dictionary<string, object?>
                {
                    ["version"] = tls.Version,
                    ["cipher"] = tls.CipherSuite,
                    ["next_protocol"] = tls.Alpn,
                    ["resumed"] = tls.Resumed,
                    ["client"] = tlsClient
                };
                if (!string.IsNullOrWhiteSpace(tls.Ja4))
                    anids["tls_ja4"] = tls.Ja4;
                network["protocol"] = "tls";
                break;

            case FlowSummaryPayload summary:
                if (!string.IsNullOrWhiteSpace(summary.AppProtocol))
                    network["protocol"] = summary.AppProtocol;
                break;

            case FlowSnapshotPayload snapshot:
                if (!string.IsNullOrWhiteSpace(snapshot.AppProtocol))
                    network["protocol"] = snapshot.AppProtocol;
                break;

            case EndpointSocketPayload ep:
                doc["host"] = new Dictionary<string, object?> { ["id"] = ep.HostId };
                doc["process"] = new Dictionary<string, object?>
                {
                    ["pid"] = ep.ProcessId,
                    ["name"] = ep.ProcessName,
                    ["executable"] = ep.ProcessPath
                };
                if (!string.IsNullOrWhiteSpace(ep.UserName))
                    doc["user"] = new Dictionary<string, object?> { ["name"] = ep.UserName };
                break;

            case SensorHealthPayload health:
                anids["sensor_health"] = new Dictionary<string, object?>
                {
                    ["health_state"] = health.HealthState,
                    ["packets_dropped"] = health.PacketsDropped,
                    ["capture_drops"] = health.CaptureDrops,
                    ["queue_depth"] = health.QueueDepth,
                    ["sensor_health_epoch"] = health.SensorHealthEpoch
                };
                break;
        }

        return doc;
    }

    private static string[] ResolveEventCategories(EventType eventType) =>
        eventType switch
        {
            EventType.signature_alert => ["intrusion_detection"],
            EventType.endpoint_socket => ["network", "process"],
            _ => ["network"]
        };

    private static string[] ResolveEventTypes(EventType eventType) =>
        eventType switch
        {
            EventType.flow_summary or EventType.flow_snapshot or EventType.endpoint_socket or EventType.dns_transaction or EventType.tls_observation => ["connection"],
            EventType.signature_alert => ["indicator"],
            EventType.sensor_health => ["info"],
            _ => ["info"]
        };

    private static string ResolveEventAction(CanonicalEvent ev) =>
        ev.Payload is EndpointSocketPayload ep && !string.IsNullOrWhiteSpace(ep.SocketAction)
            ? ep.SocketAction
            : ev.EventType.ToString();

    private static string ResolveEventDataset(CanonicalEvent ev)
    {
        var product = string.IsNullOrWhiteSpace(ev.Source.SensorProduct)
            ? "anids"
            : ev.Source.SensorProduct.Trim().ToLowerInvariant();
        var suffix = ev.EventType switch
        {
            EventType.flow_summary => product == "zeek" ? "conn" : "flow",
            EventType.flow_snapshot => "flow_snapshot",
            EventType.dns_transaction => "dns",
            EventType.tls_observation => "tls",
            EventType.signature_alert => "alert",
            EventType.sensor_health => "stats",
            EventType.endpoint_socket => "socket",
            _ => ev.EventType.ToString()
        };
        return $"{product}.{suffix}";
    }
}
