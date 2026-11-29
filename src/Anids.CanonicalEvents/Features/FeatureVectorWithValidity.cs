using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Features;

public sealed record FeatureVectorWithValidity(
    string FeatureSchemaVersion,
    string FeatureCodeVersion,
    string EventId,
    string? CommunityId,
    IReadOnlyList<string> FeatureNames,
    IReadOnlyList<double?> Values,
    IReadOnlyList<MissingReason> ValidityReasons,
    IReadOnlyList<bool> IsValidMask,
    bool SensorDegradedContext
);

public sealed record SupervisedFeatureView(
    string FeatureSchemaVersion,
    string FeatureCodeVersion,
    string EntityKey,
    IReadOnlyList<string> FeatureNames,
    IReadOnlyList<double> ImputedValues,
    IReadOnlyList<int> PresenceBits,
    bool SensorDegradedContext
);

public sealed record UnsupervisedFeatureView(
    string FeatureSchemaVersion,
    string FeatureCodeVersion,
    string EntityKey,
    IReadOnlyList<string> FeatureNames,
    IReadOnlyList<double?> RawOrBaselineDeltaValues,
    IReadOnlyList<MissingReason> ValidityReasons,
    bool SensorDegradedContext
);
