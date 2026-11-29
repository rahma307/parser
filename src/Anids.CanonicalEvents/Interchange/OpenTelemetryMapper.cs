//using Anids.CanonicalEvents.Contracts;

//namespace Anids.CanonicalEvents.Interchange;

///// <summary>
///// Maps CanonicalEvent to the OpenTelemetry Logs Data Model
///// (Timestamp, ObservedTimestamp, Resource, InstrumentationScope, Attributes, Body).
///// </summary>
//public static class OpenTelemetryMapper
//{
//    public static Dictionary<string, object?> ToOtelLogRecord(CanonicalEvent ev) => new()
//    {
//        ["Timestamp"] = ev.Time.EventTime.ToUnixTimeMilliseconds() * 1_000_000L,
//        ["ObservedTimestamp"] = ev.Time.ObservedTime.ToUnixTimeMilliseconds() * 1_000_000L,
//        ["SeverityText"] = ev.EventType == EventType.signature_alert ? "WARN" : "INFO",
//        ["Resource"] = new Dictionary<string, object?>
//        {
//            ["service.name"] = ev.Source.SensorProduct,
//            ["service.version"] = ev.Source.SensorVersion,
//            ["service.instance.id"] = ev.Source.SensorId,
//            ["anids.observation_point"] = ev.Source.ObservationPoint,
//            ["anids.config_hash"] = ev.Source.SensorConfigHash
//        },
//        ["InstrumentationScope"] = new Dictionary<string, object?>
//        {
//            ["Name"] = ContractVersions.CanonicalSchemaName,
//            ["Version"] = ContractVersions.CanonicalSchemaVersion
//        },
//        ["Attributes"] = new Dictionary<string, object?>
//        {
//            ["event.id"] = ev.EventId,
//            ["event.type"] = ev.EventType.ToString(),
//            ["network.community_id"] = ev.Correlation.CommunityId,
//            ["network.protocol.name"] = ev.Network.IpProtocol,
//            ["source.address"] = ev.Network.SrcIp,
//            ["source.port"] = ev.Network.SrcPort,
//            ["destination.address"] = ev.Network.DstIp,
//            ["destination.port"] = ev.Network.DstPort,
//            ["anids.ingest_time"] = ev.Time.IngestTime.ToString("O"),
//            ["anids.capture_degraded"] = ev.Quality.CaptureDegraded,
//            ["anids.raw_record_ref"] = ev.RawRecordRef,
//            ["anids.raw_record_hash"] = ev.RawRecordHash
//        },
//        ["Body"] = ev.Payload
//    };
//}

using System.Text.Json;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Interchange;

/// <summary>
/// Maps CanonicalEvent to the OpenTelemetry Logs Data Model
/// (Timestamp, ObservedTimestamp, Resource, InstrumentationScope, Attributes, Body).
/// Timestamps keep full 100ns tick precision; Body uses the same snake_case naming as the canonical JSON.
/// </summary>
public static class OpenTelemetryMapper
{
    private static readonly JsonSerializerOptions BodyOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    // Unix nanoseconds without truncating to milliseconds (1 tick = 100 ns).
    private static long ToUnixNanos(DateTimeOffset t) =>
        (t.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100L;

    public static Dictionary<string, object?> ToOtelLogRecord(CanonicalEvent ev) => new()
    {
        ["Timestamp"] = ToUnixNanos(ev.Time.EventTime),
        ["ObservedTimestamp"] = ToUnixNanos(ev.Time.ObservedTime),
        ["SeverityText"] = ev.EventType == EventType.signature_alert ? "WARN" : "INFO",
        ["Resource"] = new Dictionary<string, object?>
        {
            ["service.name"] = ev.Source.SensorProduct,
            ["service.version"] = ev.Source.SensorVersion,
            ["service.instance.id"] = ev.Source.SensorId,
            ["anids.observation_point"] = ev.Source.ObservationPoint,
            ["anids.config_hash"] = ev.Source.SensorConfigHash
        },
        ["InstrumentationScope"] = new Dictionary<string, object?>
        {
            ["Name"] = ContractVersions.CanonicalSchemaName,
            ["Version"] = ContractVersions.CanonicalSchemaVersion
        },
        ["Attributes"] = new Dictionary<string, object?>
        {
            ["event.id"] = ev.EventId,
            ["event.type"] = ev.EventType.ToString(),
            ["network.community_id"] = ev.Correlation.CommunityId,
            ["network.protocol.name"] = ev.Network.IpProtocol,
            ["source.address"] = ev.Network.SrcIp,
            ["source.port"] = ev.Network.SrcPort,
            ["destination.address"] = ev.Network.DstIp,
            ["destination.port"] = ev.Network.DstPort,
            ["anids.ingest_time"] = ev.Time.IngestTime.ToString("O"),
            ["anids.capture_degraded"] = ev.Quality.CaptureDegraded,
            ["anids.raw_record_ref"] = ev.RawRecordRef,
            ["anids.raw_record_hash"] = ev.RawRecordHash
        },
        // Serialize as the polymorphic base type so "payload_kind" is kept, with snake_case names.
        ["Body"] = JsonSerializer.SerializeToElement<CanonicalPayload>(ev.Payload, BodyOptions)
    };
}