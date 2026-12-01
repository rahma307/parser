using System.Text.Json;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Interchange;

/// <summary>
/// Maps CanonicalEvent to the OpenTelemetry Logs Data Model
/// (Timestamp, ObservedTimestamp, SeverityNumber, SeverityText, Resource, InstrumentationScope, Attributes, Body).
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

    public static Dictionary<string, object?> ToOtelLogRecord(CanonicalEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);

        var (severityNumber, severityText) = ResolveSeverity(ev);
        var appProtocol = ResolveAppProtocol(ev);

        var attributes = new Dictionary<string, object?>
        {
            ["event.id"] = ev.EventId,
            ["event.type"] = ev.EventType.ToString(),
            ["network.community_id"] = ev.Correlation.CommunityId,
            ["network.transport"] = ev.Network.IpProtocol,
            ["source.address"] = ev.Network.SrcIp,
            ["source.port"] = ev.Network.SrcPort,
            ["destination.address"] = ev.Network.DstIp,
            ["destination.port"] = ev.Network.DstPort,
            ["anids.ingest_time"] = ev.Time.IngestTime.ToString("O"),
            ["anids.capture_degraded"] = ev.Quality.CaptureDegraded,
            ["anids.clock_skew_adjusted"] = ev.Quality.ClockSkewAdjusted,
            ["anids.raw_record_ref"] = ev.RawRecordRef,
            ["anids.raw_record_hash"] = ev.RawRecordHash
        };

        if (ev.Quality.ClockSkewMilliseconds.HasValue)
            attributes["anids.clock_skew_ms"] = ev.Quality.ClockSkewMilliseconds.Value;

        if (!string.IsNullOrWhiteSpace(appProtocol))
            attributes["network.protocol.name"] = appProtocol;

        return new Dictionary<string, object?>
        {
            ["SchemaVersion"] = ContractVersions.OpenTelemetryLogVersion,
            ["EventName"] = $"anids.{ev.EventType}",
            ["Timestamp"] = ToUnixNanos(ev.Time.EventTime),
            ["ObservedTimestamp"] = ToUnixNanos(ev.Time.IngestTime),
            ["SeverityNumber"] = severityNumber,
            ["SeverityText"] = severityText,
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
            ["Attributes"] = attributes,
            // Serialize as the polymorphic base type so "payload_kind" is kept, with snake_case names.
            ["Body"] = JsonSerializer.SerializeToElement<CanonicalPayload>(ev.Payload, BodyOptions)
        };
    }

    private static (int SeverityNumber, string SeverityText) ResolveSeverity(CanonicalEvent ev) =>
        ev.Payload switch
        {
            SignatureAlertPayload alert => alert.Severity == 1 ? (17, "ERROR") : (13, "WARN"),
            SensorHealthPayload health => string.Equals(health.HealthState, "degraded", StringComparison.OrdinalIgnoreCase)
                ? (13, "WARN")
                : (9, "INFO"),
            _ => (9, "INFO")
        };

    private static string? ResolveAppProtocol(CanonicalEvent ev) =>
        ev.Payload switch
        {
            FlowSnapshotPayload snap => snap.AppProtocol,
            FlowSummaryPayload summary => summary.AppProtocol,
            SignatureAlertPayload alert => alert.AppProtocol,
            DnsTransactionPayload => "dns",
            TlsObservationPayload => "tls",
            _ => null
        };
}
