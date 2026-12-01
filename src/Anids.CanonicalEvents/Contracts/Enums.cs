using System.Text.Json.Serialization;

namespace Anids.CanonicalEvents.Contracts;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EventType
{
    flow_snapshot,
    flow_summary,
    dns_transaction,
    tls_observation,
    signature_alert,
    sensor_health,
    endpoint_socket
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum Direction
{
    initiator_to_responder,
    responder_to_initiator,
    unknown
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum MissingReason
{
    valid,
    not_applicable,
    not_yet_available,
    not_observed,
    source_omitted,
    inconsistent_source,
    inconsistent_source_no_capture_loss,
    encrypted_or_hidden,
    truncated,
    parser_error,
    redacted,
    unknown
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FlowStage
{
    early,
    active,
    final
}
