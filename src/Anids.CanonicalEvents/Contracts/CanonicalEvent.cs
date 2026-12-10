using System.Text.Json;
using System.Text.Json.Serialization;

namespace Anids.CanonicalEvents.Contracts;

public sealed record EventIdentity(
    string ProducerId,
    string ProducerEpoch,
    string SourceRecordId
);

public sealed record SourceProvenance(
    string SensorId,
    string SensorEpoch,
    string SensorProduct,
    string SensorVersion,
    string SensorConfigHash,
    string ObservationPoint
);

/// <summary>
/// Distinct canonical timestamps:
/// - <see cref="EventTime"/>: when the network/host activity occurred (sensor clock).
/// - <see cref="ObservedTime"/>: sensor observation time when provided, otherwise <see cref="ArchivedTime"/>.
/// - <see cref="IngestTime"/>: normalizer ingestion time (guaranteed &gt;= <see cref="ArchivedTime"/>).
/// - <see cref="ArchivedTime"/>: Layer 1 archive append timestamp (<c>NativeArchiveEntry.ArchivedAtUtc</c>).
/// </summary>
public sealed record EventTimestamps(
    DateTimeOffset EventTime,
    DateTimeOffset ObservedTime,
    DateTimeOffset IngestTime,
    DateTimeOffset? ArchivedTime = null
);

public sealed record CorrelationMetadata(
    string? NativeFlowId,
    string? CommunityId,
    ushort CommunityIdSeed,
    string ObservationDomain
);

public sealed record NetworkAccounting(
    long? Packets,
    long? L3Bytes,
    long? L4PayloadBytes,
    long? WireBytes,
    long? OrigPackets = null,
    long? RespPackets = null,
    long? OrigL3Bytes = null,
    long? RespL3Bytes = null,
    long? OrigL4PayloadBytes = null,
    long? RespL4PayloadBytes = null,
    long? OrigWireBytes = null,
    long? RespWireBytes = null
);

public sealed record NetworkContext(
    string IpProtocol,
    string? SrcIp,
    int? SrcPort,
    string? DstIp,
    int? DstPort,
    Direction Direction,
    bool InitiatorKnown,
    NetworkAccounting Accounting
);

public sealed record ObservationQuality(
    bool CaptureDegraded,
    bool Truncated,
    long? MissedBytes,
    string? SensorHealthEpoch,
    IReadOnlyDictionary<string, MissingReason> MissingReasons,
    bool ClockSkewAdjusted = false,
    double? ClockSkewMilliseconds = null
);

public sealed record CanonicalEvent(
    string SchemaName,
    string SchemaVersion,
    EventType EventType,
    string EventId,
    EventIdentity Identity,
    SourceProvenance Source,
    EventTimestamps Time,
    CorrelationMetadata Correlation,
    NetworkContext Network,
    CanonicalPayload Payload,
    ObservationQuality Quality,
    string RawRecordRef,
    string RawRecordHash
)
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);

    /// <summary>
    /// Builds a deterministic, retry-safe event ID anchored to the sensor's identity and epoch
    /// so archive replays across normalizer restarts produce the exact same event_id.
    /// </summary>
    public static string BuildRetrySafeEventId(
        SourceProvenance source,
        string sourceRecordId,
        EventType eventType,
        int? snapshotSequence = null) =>
        BuildRetrySafeEventId(source.SensorId, source.SensorEpoch, sourceRecordId, eventType, snapshotSequence);

    public static string BuildRetrySafeEventId(
        string producerId,
        string producerEpoch,
        string sourceRecordId,
        EventType eventType,
        int? snapshotSequence = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(producerId);
        ArgumentException.ThrowIfNullOrWhiteSpace(producerEpoch);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceRecordId);

        var seqPart = snapshotSequence.HasValue ? $":seq-{snapshotSequence.Value}" : string.Empty;
        return $"{EscapeIdPart(producerId)}:{EscapeIdPart(producerEpoch)}:{EscapeIdPart(sourceRecordId)}:{eventType}{seqPart}";
    }

    private static string EscapeIdPart(string value) =>
        value.Replace("%", "%25", StringComparison.Ordinal)
             .Replace(":", "%3A", StringComparison.Ordinal);
}