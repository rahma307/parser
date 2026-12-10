using System.Globalization;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Validation;

public sealed class ContractValidationException : Exception
{
    public ContractValidationException(string message) : base(message) { }
}

public static class ContractValidator
{
    private static readonly Version SupportedCanonicalVersion = Version.Parse(ContractVersions.CanonicalSchemaVersion);

    public static void Validate(CanonicalEvent ev)
    {
        if (ev is null)
            throw new ContractValidationException("CanonicalEvent cannot be null.");

        if (ev.SchemaName != ContractVersions.CanonicalSchemaName)
            throw new ContractValidationException($"Unexpected schema_name: '{ev.SchemaName}'.");

        ValidateSchemaVersionCompatibility(ev.SchemaVersion);

        if (ev.Identity is null || ev.Source is null || ev.Time is null ||
            ev.Correlation is null || ev.Network is null || ev.Network.Accounting is null || ev.Quality is null)
        {
            throw new ContractValidationException("All canonical event sections (identity, source, time, correlation, network, quality) are required.");
        }

        if (ev.Payload is null)
            throw new ContractValidationException("payload is required.");

        if (string.IsNullOrWhiteSpace(ev.EventId) || string.IsNullOrWhiteSpace(ev.Identity.SourceRecordId))
            throw new ContractValidationException("event_id and source_record_id are required.");

        if (!string.IsNullOrWhiteSpace(ev.Correlation.NativeFlowId) &&
            string.Equals(ev.EventId, ev.Correlation.NativeFlowId, StringComparison.Ordinal))
        {
            throw new ContractValidationException("event_id must not be conflated with native_flow_id.");
        }

        if (!string.IsNullOrWhiteSpace(ev.Correlation.CommunityId) &&
            string.Equals(ev.EventId, ev.Correlation.CommunityId, StringComparison.Ordinal))
        {
            throw new ContractValidationException("event_id must not be conflated with community_id.");
        }

        if (string.IsNullOrWhiteSpace(ev.Source.SensorId) ||
            string.IsNullOrWhiteSpace(ev.Source.SensorEpoch) ||
            string.IsNullOrWhiteSpace(ev.Source.SensorProduct) ||
            string.IsNullOrWhiteSpace(ev.Source.SensorVersion) ||
            string.IsNullOrWhiteSpace(ev.Source.SensorConfigHash) ||
            string.IsNullOrWhiteSpace(ev.Source.ObservationPoint))
        {
            throw new ContractValidationException("Complete sensor provenance is required.");
        }

        if (ev.Time.EventTime == default || ev.Time.ObservedTime == default || ev.Time.IngestTime == default)
            throw new ContractValidationException("event_time, observed_time, and ingest_time must all be populated.");

        if (ev.Time.ObservedTime.ToUniversalTime() < ev.Time.EventTime.ToUniversalTime())
            throw new ContractValidationException("observed_time cannot be earlier than event_time.");

        if (ev.Time.ArchivedTime.HasValue &&
            ev.Time.IngestTime.ToUniversalTime() < ev.Time.ArchivedTime.Value.ToUniversalTime())
        {
            throw new ContractValidationException("ingest_time cannot be earlier than archived_time.");
        }

        if (ev.Network.SrcIp is not null &&
            (!IpAddressNormalizer.TryNormalizeStrict(ev.Network.SrcIp, out var canonicalSrcIp) ||
             !string.Equals(ev.Network.SrcIp, canonicalSrcIp, StringComparison.Ordinal)))
        {
            throw new ContractValidationException($"src_ip '{ev.Network.SrcIp}' is invalid or not in canonical RFC 5952 / dotted-decimal format.");
        }

        if (ev.Network.DstIp is not null &&
            (!IpAddressNormalizer.TryNormalizeStrict(ev.Network.DstIp, out var canonicalDstIp) ||
             !string.Equals(ev.Network.DstIp, canonicalDstIp, StringComparison.Ordinal)))
        {
            throw new ContractValidationException($"dst_ip '{ev.Network.DstIp}' is invalid or not in canonical RFC 5952 / dotted-decimal format.");
        }

        if (ev.Network.SrcPort is < 0 or > ushort.MaxValue ||
            ev.Network.DstPort is < 0 or > ushort.MaxValue)
        {
            throw new ContractValidationException("src_port and dst_port must be within 0..65535 when present.");
        }

        if (!ev.Network.InitiatorKnown && ev.Network.Direction != Direction.unknown)
            throw new ContractValidationException("direction must be 'unknown' when initiator_known is false.");

        var acc = ev.Network.Accounting;
        if (acc.Packets < 0 ||
            acc.L3Bytes < 0 ||
            acc.L4PayloadBytes < 0 ||
            acc.WireBytes < 0 ||
            acc.OrigPackets < 0 ||
            acc.RespPackets < 0 ||
            acc.OrigL3Bytes < 0 ||
            acc.RespL3Bytes < 0 ||
            acc.OrigL4PayloadBytes < 0 ||
            acc.RespL4PayloadBytes < 0 ||
            acc.OrigWireBytes < 0 ||
            acc.RespWireBytes < 0 ||
            ev.Quality.MissedBytes < 0)
        {
            throw new ContractValidationException("Network accounting and quality counters cannot be negative.");
        }

        // L3Bytes >= L4PayloadBytes holds even under snaplen truncation (snaplen only reduces captured WireBytes).
        if (acc.L3Bytes.HasValue && acc.L4PayloadBytes.HasValue && acc.L3Bytes.Value < acc.L4PayloadBytes.Value)
            throw new ContractValidationException($"Inconsistent byte accounting: l3_bytes ({acc.L3Bytes.Value}) cannot be less than l4_payload_bytes ({acc.L4PayloadBytes.Value}).");

        if (acc.OrigL3Bytes.HasValue && acc.OrigL4PayloadBytes.HasValue && acc.OrigL3Bytes.Value < acc.OrigL4PayloadBytes.Value)
            throw new ContractValidationException($"Inconsistent byte accounting: orig_l3_bytes ({acc.OrigL3Bytes.Value}) cannot be less than orig_l4_payload_bytes ({acc.OrigL4PayloadBytes.Value}).");

        if (acc.RespL3Bytes.HasValue && acc.RespL4PayloadBytes.HasValue && acc.RespL3Bytes.Value < acc.RespL4PayloadBytes.Value)
            throw new ContractValidationException($"Inconsistent byte accounting: resp_l3_bytes ({acc.RespL3Bytes.Value}) cannot be less than resp_l4_payload_bytes ({acc.RespL4PayloadBytes.Value}).");

        if (!ev.Quality.Truncated)
        {
            if (acc.WireBytes.HasValue && acc.L3Bytes.HasValue && acc.WireBytes.Value < acc.L3Bytes.Value)
                throw new ContractValidationException($"Inconsistent byte accounting: wire_bytes ({acc.WireBytes.Value}) cannot be less than l3_bytes ({acc.L3Bytes.Value}).");

            if (acc.WireBytes.HasValue && acc.L4PayloadBytes.HasValue && acc.WireBytes.Value < acc.L4PayloadBytes.Value)
                throw new ContractValidationException($"Inconsistent byte accounting: wire_bytes ({acc.WireBytes.Value}) cannot be less than l4_payload_bytes ({acc.L4PayloadBytes.Value}).");

            if (acc.OrigWireBytes.HasValue && acc.OrigL3Bytes.HasValue && acc.OrigWireBytes.Value < acc.OrigL3Bytes.Value)
                throw new ContractValidationException($"Inconsistent byte accounting: orig_wire_bytes ({acc.OrigWireBytes.Value}) cannot be less than orig_l3_bytes ({acc.OrigL3Bytes.Value}).");

            if (acc.OrigWireBytes.HasValue && acc.OrigL4PayloadBytes.HasValue && acc.OrigWireBytes.Value < acc.OrigL4PayloadBytes.Value)
                throw new ContractValidationException($"Inconsistent byte accounting: orig_wire_bytes ({acc.OrigWireBytes.Value}) cannot be less than orig_l4_payload_bytes ({acc.OrigL4PayloadBytes.Value}).");

            if (acc.RespWireBytes.HasValue && acc.RespL3Bytes.HasValue && acc.RespWireBytes.Value < acc.RespL3Bytes.Value)
                throw new ContractValidationException($"Inconsistent byte accounting: resp_wire_bytes ({acc.RespWireBytes.Value}) cannot be less than resp_l3_bytes ({acc.RespL3Bytes.Value}).");

            if (acc.RespWireBytes.HasValue && acc.RespL4PayloadBytes.HasValue && acc.RespWireBytes.Value < acc.RespL4PayloadBytes.Value)
                throw new ContractValidationException($"Inconsistent byte accounting: resp_wire_bytes ({acc.RespWireBytes.Value}) cannot be less than resp_l4_payload_bytes ({acc.RespL4PayloadBytes.Value}).");
        }

        ValidatePayloadMatchesEventType(ev);
        ValidateStringLengthBounds(ev);

        var snapshotSequence = ev.Payload is FlowSnapshotPayload fs ? (int?)fs.SnapshotSequence : null;
        var expectedEventId = CanonicalEvent.BuildRetrySafeEventId(
            ev.Source, ev.Identity.SourceRecordId, ev.EventType, snapshotSequence);
        if (!string.Equals(ev.EventId, expectedEventId, StringComparison.Ordinal))
        {
            throw new ContractValidationException(
                $"event_id '{ev.EventId}' does not match expected identity-derived event_id '{expectedEventId}'.");
        }

        if (string.IsNullOrWhiteSpace(ev.RawRecordRef) || string.IsNullOrWhiteSpace(ev.RawRecordHash))
            throw new ContractValidationException("raw_record_ref and raw_record_hash are required.");
    }

    private static void ValidateSchemaVersionCompatibility(string schemaVersion)
    {
        if (string.IsNullOrWhiteSpace(schemaVersion))
            throw new ContractValidationException("schema_version is required.");

        var parts = schemaVersion.Split('.');
        if (parts.Length != 3 ||
            !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major) ||
            !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out _) ||
            !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            throw new ContractValidationException($"Invalid SemVer schema_version: '{schemaVersion}'. Expected 'major.minor.patch'.");
        }

        if (major != SupportedCanonicalVersion.Major)
        {
            throw new ContractValidationException(
                $"Incompatible schema_version '{schemaVersion}'. Supported major version is {SupportedCanonicalVersion.Major}.x.x.");
        }
    }

    private static void ValidatePayloadMatchesEventType(CanonicalEvent ev)
    {
        var valid = ev.EventType switch
        {
            EventType.flow_snapshot => ev.Payload is FlowSnapshotPayload snap && snap.SnapshotSequence > 0,
            EventType.flow_summary => ev.Payload is FlowSummaryPayload,
            EventType.dns_transaction => ev.Payload is DnsTransactionPayload,
            EventType.tls_observation => ev.Payload is TlsObservationPayload,
            EventType.signature_alert => ev.Payload is SignatureAlertPayload,
            EventType.sensor_health => ev.Payload is SensorHealthPayload,
            EventType.endpoint_socket => ev.Payload is EndpointSocketPayload,
            _ => false
        };

        if (!valid)
            throw new ContractValidationException($"Payload type '{ev.Payload.GetType().Name}' does not match event_type '{ev.EventType}' or has invalid sequence.");

        if (ev.Payload is FlowSnapshotPayload snapshot && (snapshot.Stage == FlowStage.final) != snapshot.IsFinal)
            throw new ContractValidationException($"FlowSnapshotPayload stage '{snapshot.Stage}' is inconsistent with is_final={snapshot.IsFinal}.");

        if (ev.Payload is FlowSummaryPayload summary && (summary.Stage == FlowStage.final) != summary.IsFinal)
            throw new ContractValidationException($"FlowSummaryPayload stage '{summary.Stage}' is inconsistent with is_final={summary.IsFinal}.");
    }

    private static void ValidateStringLengthBounds(CanonicalEvent ev)
    {
        EnsureMaxLength(ev.Identity.SourceRecordId, 512, "source_record_id");
        EnsureMaxLength(ev.Correlation.NativeFlowId, 512, "native_flow_id");

        switch (ev.Payload)
        {
            case DnsTransactionPayload dns:
                EnsureMaxLength(dns.QueryName, 255, "query_name");
                break;

            case TlsObservationPayload tls:
                EnsureMaxLength(tls.Sni, 255, "sni");
                EnsureMaxLength(tls.Alpn, 512, "alpn");
                EnsureMaxLength(tls.Ja4, 128, "ja4");
                break;

            case FlowSnapshotPayload snap:
                EnsureMaxLength(snap.Sni, 255, "sni");
                EnsureMaxLength(snap.Alpn, 512, "alpn");
                EnsureMaxLength(snap.Ja4, 128, "ja4");
                break;

            case SignatureAlertPayload alert:
                EnsureMaxLength(alert.Signature, 1024, "signature");
                EnsureMaxLength(alert.Category, 1024, "category");
                break;

            case EndpointSocketPayload ep:
                EnsureMaxLength(ep.ProcessName, 1024, "process_name");
                EnsureMaxLength(ep.UserName, 1024, "user_name");
                EnsureMaxLength(ep.ProcessPath, 4096, "process_path");
                break;
        }
    }

    private static void EnsureMaxLength(string? value, int maxLength, string fieldName)
    {
        if (value is not null && value.Length > maxLength)
            throw new ContractValidationException($"Field '{fieldName}' exceeds maximum allowed length of {maxLength} characters (actual: {value.Length}).");
    }
}
