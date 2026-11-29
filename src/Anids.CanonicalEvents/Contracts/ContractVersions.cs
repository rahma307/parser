namespace Anids.CanonicalEvents.Contracts;

/// <summary>
/// Tracks independent contract versions so schema shape, ML feature semantics,
/// feature extraction code, and external interchange targets evolve separately.
/// </summary>
public static class ContractVersions
{
    public const string CanonicalSchemaName = "anids.canonical_event";
    public const string CanonicalSchemaVersion = "1.0.0";
    public const string FeatureSchemaVersion = "1.0.0";
    public const string FeatureCodeVersion = "0.2.0";
    public const string OcsfVersion = "1.10.0";
    public const string EcsVersion = "8.11.0";
    public const string OpenTelemetryLogVersion = "1.0.0";
}
