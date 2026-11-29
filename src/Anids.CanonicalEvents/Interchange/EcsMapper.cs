//using Anids.CanonicalEvents.Contracts;

//namespace Anids.CanonicalEvents.Interchange;

///// <summary>
///// Maps CanonicalEvent to Elastic Common Schema (ECS), preserving the distinction between
///// @timestamp (event_time), event.created (observed_time), and event.ingested (ingest_time).
///// </summary>
//public static class EcsMapper
//{
//    public static Dictionary<string, object?> ToEcsDocument(CanonicalEvent ev) => new()
//    {
//        ["@timestamp"] = ev.Time.EventTime.ToString("O"),
//        ["ecs"] = new Dictionary<string, object?> { ["version"] = ContractVersions.EcsVersion },
//        ["event"] = new Dictionary<string, object?>
//        {
//            ["id"] = ev.EventId,
//            ["kind"] = ev.EventType == EventType.signature_alert ? "alert" : "event",
//            ["category"] = new[] { ev.EventType == EventType.endpoint_socket ? "process" : "network" },
//            ["created"] = ev.Time.ObservedTime.ToString("O"),
//            ["ingested"] = ev.Time.IngestTime.ToString("O")
//        },
//        ["observer"] = new Dictionary<string, object?>
//        {
//            ["name"] = ev.Source.SensorId,
//            ["product"] = ev.Source.SensorProduct,
//            ["version"] = ev.Source.SensorVersion,
//            ["ingress"] = new Dictionary<string, object?> { ["interface"] = new Dictionary<string, object?> { ["name"] = ev.Source.ObservationPoint } }
//        },
//        ["source"] = new Dictionary<string, object?> { ["ip"] = ev.Network.SrcIp, ["port"] = ev.Network.SrcPort },
//        ["destination"] = new Dictionary<string, object?> { ["ip"] = ev.Network.DstIp, ["port"] = ev.Network.DstPort },
//        ["network"] = new Dictionary<string, object?>
//        {
//            ["transport"] = ev.Network.IpProtocol,
//            ["community_id"] = ev.Correlation.CommunityId,
//            ["direction"] = ev.Network.Direction.ToString(),
//            ["packets"] = ev.Network.Accounting.Packets,
//            ["bytes"] = ev.Network.Accounting.L4PayloadBytes ?? ev.Network.Accounting.L3Bytes
//        },
//        ["anids"] = new Dictionary<string, object?>
//        {
//            ["schema_version"] = ev.SchemaVersion,
//            ["event_type"] = ev.EventType.ToString(),
//            ["capture_degraded"] = ev.Quality.CaptureDegraded,
//            ["missing_reasons"] = ev.Quality.MissingReasons,
//            ["raw_record_ref"] = ev.RawRecordRef,
//            ["raw_record_hash"] = ev.RawRecordHash,
//            ["l3_bytes"] = ev.Network.Accounting.L3Bytes,
//            ["l4_payload_bytes"] = ev.Network.Accounting.L4PayloadBytes,
//        }
//    };
//}


using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Interchange;

/// <summary>
/// Maps CanonicalEvent to Elastic Common Schema (ECS), preserving the distinction between
/// @timestamp (event_time), event.created (observed_time), and event.ingested (ingest_time).
/// ECS semantics are respected: network.bytes is TOTAL bytes (L3) and is omitted when unknown;
/// network.direction is omitted because the canonical direction (initiator/responder) is not an
/// ECS value. A-NIDS-specific accounting and direction live in the explicit "anids" extension.
/// </summary>
public static class EcsMapper
{
    public static Dictionary<string, object?> ToEcsDocument(CanonicalEvent ev)
    {
        var acc = ev.Network.Accounting;

        var network = new Dictionary<string, object?>
        {
            ["transport"] = ev.Network.IpProtocol,
            ["community_id"] = ev.Correlation.CommunityId
        };
        if (acc.Packets.HasValue) network["packets"] = acc.Packets.Value;
        if (acc.L3Bytes.HasValue) network["bytes"] = acc.L3Bytes.Value; // never L4 payload: ECS bytes = total

        return new Dictionary<string, object?>
        {
            ["@timestamp"] = ev.Time.EventTime.ToString("O"),
            ["ecs"] = new Dictionary<string, object?> { ["version"] = ContractVersions.EcsVersion },
            ["event"] = new Dictionary<string, object?>
            {
                ["id"] = ev.EventId,
                ["kind"] = ev.EventType == EventType.signature_alert ? "alert" : "event",
                ["category"] = new[] { ev.EventType == EventType.endpoint_socket ? "process" : "network" },
                ["created"] = ev.Time.ObservedTime.ToString("O"),
                ["ingested"] = ev.Time.IngestTime.ToString("O")
            },
            ["observer"] = new Dictionary<string, object?>
            {
                ["name"] = ev.Source.SensorId,
                ["product"] = ev.Source.SensorProduct,
                ["version"] = ev.Source.SensorVersion,
                ["ingress"] = new Dictionary<string, object?> { ["interface"] = new Dictionary<string, object?> { ["name"] = ev.Source.ObservationPoint } }
            },
            ["source"] = new Dictionary<string, object?> { ["ip"] = ev.Network.SrcIp, ["port"] = ev.Network.SrcPort },
            ["destination"] = new Dictionary<string, object?> { ["ip"] = ev.Network.DstIp, ["port"] = ev.Network.DstPort },
            ["network"] = network,
            ["anids"] = new Dictionary<string, object?>
            {
                ["schema_version"] = ev.SchemaVersion,
                ["event_type"] = ev.EventType.ToString(),
                ["direction"] = ev.Network.Direction.ToString(),
                ["initiator_known"] = ev.Network.InitiatorKnown,
                ["capture_degraded"] = ev.Quality.CaptureDegraded,
                ["missing_reasons"] = ev.Quality.MissingReasons,
                ["raw_record_ref"] = ev.RawRecordRef,
                ["raw_record_hash"] = ev.RawRecordHash,
                ["l3_bytes"] = acc.L3Bytes,
                ["l4_payload_bytes"] = acc.L4PayloadBytes,
                ["wire_bytes"] = acc.WireBytes
            }
        };
    }
}