using System.Text.Json.Serialization;

namespace Anids.CanonicalEvents.Contracts;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "payload_kind")]
[JsonDerivedType(typeof(FlowSnapshotPayload), "flow_snapshot")]
[JsonDerivedType(typeof(FlowSummaryPayload), "flow_summary")]
[JsonDerivedType(typeof(DnsTransactionPayload), "dns_transaction")]
[JsonDerivedType(typeof(TlsObservationPayload), "tls_observation")]
[JsonDerivedType(typeof(SignatureAlertPayload), "signature_alert")]
[JsonDerivedType(typeof(SensorHealthPayload), "sensor_health")]
[JsonDerivedType(typeof(EndpointSocketPayload), "endpoint_socket")]
public abstract record CanonicalPayload;

public sealed record FlowSnapshotPayload(
    FlowStage Stage,
    string? CheckpointName,
    int SnapshotSequence,
    DateTimeOffset FlowStartTime,
    DateTimeOffset LastSeenTime,
    DateTimeOffset SnapshotTime,
    bool IsFinal,
    string? AppProtocol,
    string? Sni,
    string? Alpn,
    string? Ja4
) : CanonicalPayload;

public sealed record FlowSummaryPayload(
    FlowStage Stage,
    double? DurationSeconds,
    string? ConnState,
    string? History,
    bool IsFinal,
    string? AppProtocol,
    DateTimeOffset? FlowStartTime = null,
    DateTimeOffset? FlowEndTime = null
) : CanonicalPayload;

public sealed record DnsAnswerRecord(
    string? RecordName,
    string? RecordType,
    long? Ttl,
    string Data
);

public sealed record DnsTransactionPayload(
    string? QueryName,
    string? QueryType,
    string? ResponseCode,
    IReadOnlyList<string> Answers,
    int? TransactionId,
    IReadOnlyList<DnsAnswerRecord>? AnswerDetails = null
) : CanonicalPayload;

public sealed record TlsObservationPayload(
    string? Version,
    string? Sni,
    string? Alpn,
    string? Ja4,
    string? CipherSuite,
    bool? Resumed
) : CanonicalPayload;

public sealed record SignatureAlertPayload(
    long? SignatureId,
    string? Signature,
    string? Category,
    int? Severity,
    int? Revision,
    string? AppProtocol
) : CanonicalPayload;

public sealed record SensorHealthPayload(
    string HealthState,
    long? PacketsDropped,
    long? CaptureDrops,
    double? QueueDepth,
    string? SensorHealthEpoch
) : CanonicalPayload;

public sealed record EndpointSocketPayload(
    string HostId,
    int ProcessId,
    string ProcessName,
    string? ProcessPath,
    string? UserName,
    string SocketAction
) : CanonicalPayload;