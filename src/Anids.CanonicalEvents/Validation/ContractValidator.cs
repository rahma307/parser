//using Anids.CanonicalEvents.Contracts;

//namespace Anids.CanonicalEvents.Validation;

//public sealed class ContractValidationException : Exception
//{
//    public ContractValidationException(string message) : base(message) { }
//}

//public static class ContractValidator
//{
//    public static void Validate(CanonicalEvent ev)
//    {
//        if (ev.SchemaName != ContractVersions.CanonicalSchemaName)
//            throw new ContractValidationException($"Unexpected schema_name: '{ev.SchemaName}'.");

//        if (string.IsNullOrWhiteSpace(ev.SchemaVersion))
//            throw new ContractValidationException("schema_version is required.");

//        if (string.IsNullOrWhiteSpace(ev.EventId) || string.IsNullOrWhiteSpace(ev.Identity.SourceRecordId))
//            throw new ContractValidationException("event_id and source_record_id are required.");

//        if (!string.IsNullOrWhiteSpace(ev.Correlation.NativeFlowId) &&
//            string.Equals(ev.EventId, ev.Correlation.NativeFlowId, StringComparison.Ordinal))
//        {
//            throw new ContractValidationException("event_id must not be conflated with native_flow_id.");
//        }

//        if (!string.IsNullOrWhiteSpace(ev.Correlation.CommunityId) &&
//            string.Equals(ev.EventId, ev.Correlation.CommunityId, StringComparison.Ordinal))
//        {
//            throw new ContractValidationException("event_id must not be conflated with community_id.");
//        }

//        if (string.IsNullOrWhiteSpace(ev.Source.SensorId) ||
//            string.IsNullOrWhiteSpace(ev.Source.SensorEpoch) ||
//            string.IsNullOrWhiteSpace(ev.Source.SensorProduct) ||
//            string.IsNullOrWhiteSpace(ev.Source.SensorVersion) ||
//            string.IsNullOrWhiteSpace(ev.Source.SensorConfigHash) ||
//            string.IsNullOrWhiteSpace(ev.Source.ObservationPoint))
//        {
//            throw new ContractValidationException("Complete sensor provenance is required.");
//        }

//        if (ev.Time.EventTime == default || ev.Time.ObservedTime == default || ev.Time.IngestTime == default)
//            throw new ContractValidationException("event_time, observed_time, and ingest_time must all be populated.");

//        if (!ev.Network.InitiatorKnown && ev.Network.Direction != Direction.unknown)
//            throw new ContractValidationException("direction must be 'unknown' when initiator_known is false.");

//        if (ev.Network.Accounting.Packets < 0 ||
//            ev.Network.Accounting.L3Bytes < 0 ||
//            ev.Network.Accounting.L4PayloadBytes < 0 ||
//            ev.Network.Accounting.WireBytes < 0 ||
//            ev.Quality.MissedBytes < 0)
//        {
//            throw new ContractValidationException("Network accounting and quality counters cannot be negative.");
//        }

//        ValidatePayloadMatchesEventType(ev);

//        if (string.IsNullOrWhiteSpace(ev.RawRecordRef) || string.IsNullOrWhiteSpace(ev.RawRecordHash))
//            throw new ContractValidationException("raw_record_ref and raw_record_hash are required.");
//    }

//    private static void ValidatePayloadMatchesEventType(CanonicalEvent ev)
//    {
//        var valid = ev.EventType switch
//        {
//            EventType.flow_snapshot => ev.Payload is FlowSnapshotPayload snap && snap.SnapshotSequence > 0,
//            EventType.flow_summary => ev.Payload is FlowSummaryPayload,
//            EventType.dns_transaction => ev.Payload is DnsTransactionPayload,
//            EventType.tls_observation => ev.Payload is TlsObservationPayload,
//            EventType.signature_alert => ev.Payload is SignatureAlertPayload,
//            EventType.sensor_health => ev.Payload is SensorHealthPayload,
//            EventType.endpoint_socket => ev.Payload is EndpointSocketPayload,
//            _ => false
//        };

//        if (!valid)
//            throw new ContractValidationException($"Payload type '{ev.Payload.GetType().Name}' does not match event_type '{ev.EventType}' or has invalid sequence.");
//    }
//}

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
        if (ev.SchemaName != ContractVersions.CanonicalSchemaName)
            throw new ContractValidationException($"Unexpected schema_name: '{ev.SchemaName}'.");

        ValidateSchemaVersionCompatibility(ev.SchemaVersion);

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

        if (!ev.Network.InitiatorKnown && ev.Network.Direction != Direction.unknown)
            throw new ContractValidationException("direction must be 'unknown' when initiator_known is false.");

        if (ev.Network.Accounting.Packets < 0 ||
            ev.Network.Accounting.L3Bytes < 0 ||
            ev.Network.Accounting.L4PayloadBytes < 0 ||
            ev.Network.Accounting.WireBytes < 0 ||
            ev.Quality.MissedBytes < 0)
        {
            throw new ContractValidationException("Network accounting and quality counters cannot be negative.");
        }

        ValidatePayloadMatchesEventType(ev);

        if (string.IsNullOrWhiteSpace(ev.RawRecordRef) || string.IsNullOrWhiteSpace(ev.RawRecordHash))
            throw new ContractValidationException("raw_record_ref and raw_record_hash are required.");
    }

    private static void ValidateSchemaVersionCompatibility(string schemaVersion)
    {
        if (string.IsNullOrWhiteSpace(schemaVersion))
            throw new ContractValidationException("schema_version is required.");

        var parts = schemaVersion.Split('.');
        if (parts.Length != 3 ||
            !int.TryParse(parts[0], out var major) ||
            !int.TryParse(parts[1], out var minor) ||
            !int.TryParse(parts[2], out var patch) ||
            major < 0 || minor < 0 || patch < 0)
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
    }
}