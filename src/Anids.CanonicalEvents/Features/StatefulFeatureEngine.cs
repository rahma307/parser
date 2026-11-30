//using Anids.CanonicalEvents.Contracts;

//namespace Anids.CanonicalEvents.Features;

///// <summary>
///// Maintains sliding time-window state per flow/entity, tracks rolling baselines,
///// and produces separate supervised (imputed + presence bits) and unsupervised (baseline-delta) feature views.
///// </summary>
//public sealed class StatefulFeatureEngine
//{
//    private readonly TimeSpan _windowSize;
//    private readonly Dictionary<string, List<CanonicalEvent>> _entityWindows = new(StringComparer.Ordinal);
//    private double _baselineMeanBytes;
//    private long _baselineSamples;

//    public StatefulFeatureEngine(TimeSpan? windowSize = null)
//    {
//        _windowSize = windowSize ?? TimeSpan.FromMinutes(5);
//    }

//    public double CurrentBaselineMeanBytes => _baselineMeanBytes;

//    public (SupervisedFeatureView Supervised, UnsupervisedFeatureView Unsupervised) UpdateAndExtract(CanonicalEvent ev)
//    {
//        var baseId = ev.Correlation.CommunityId ?? ev.Network.SrcIp ?? ev.EventId;
//        var entityKey = $"{baseId}|{ev.Correlation.ObservationDomain}";

//        if (!_entityWindows.TryGetValue(entityKey, out var windowEvents))
//        {
//            windowEvents = new List<CanonicalEvent>();
//            _entityWindows[entityKey] = windowEvents;
//        }

//        windowEvents.Add(ev);
//        var cutoff = ev.Time.EventTime.ToUniversalTime() - _windowSize;
//        windowEvents.RemoveAll(e => e.Time.EventTime.ToUniversalTime() < cutoff);

//        var totalL4Bytes = windowEvents
//            .Select(e => e.Network.Accounting.L4PayloadBytes)
//            .Where(v => v.HasValue)
//            .Sum(v => v!.Value);

//        var hasBytes = windowEvents.Any(e => e.Network.Accounting.L4PayloadBytes.HasValue);
//        var degraded = windowEvents.Any(e => e.Quality.CaptureDegraded);

//        // Do not pollute the rolling baseline with capture-degraded observations.
//        if (hasBytes && !degraded)
//        {
//            _baselineSamples++;
//            _baselineMeanBytes += (totalL4Bytes - _baselineMeanBytes) / _baselineSamples;
//        }

//        var alertCount = windowEvents.Count(e => e.EventType == EventType.signature_alert);
//        var distinctTypes = windowEvents.Select(e => e.EventType).Distinct().Count();

//        var singleFv = FlowFeatureExtractor.Extract(ev);
//        var sniLen = singleFv.Values[2];

//        var featureNames = new[] { "window_l4_payload_bytes", "window_event_count", "window_alert_count", "distinct_event_types", "sni_len" };

//        var supervisedImputed = new double[]
//        {
//            hasBytes ? totalL4Bytes : 0.0,
//            windowEvents.Count,
//            alertCount,
//            distinctTypes,
//            sniLen ?? 0.0
//        };
//        var presenceBits = new int[]
//        {
//            hasBytes ? 1 : 0,
//            1,
//            1,
//            1,
//            sniLen.HasValue ? 1 : 0
//        };

//        var byteDelta = hasBytes ? (double?)(totalL4Bytes - _baselineMeanBytes) : null;
//        var unsupervisedVals = new double?[]
//        {
//            byteDelta,
//            windowEvents.Count,
//            alertCount,
//            distinctTypes,
//            sniLen
//        };
//        var unsupervisedReasons = new MissingReason[]
//        {
//            hasBytes ? MissingReason.valid : MissingReason.not_observed,
//            MissingReason.valid,
//            MissingReason.valid,
//            MissingReason.valid,
//            singleFv.ValidityReasons[2]
//        };

//        var supervised = new SupervisedFeatureView(
//            ContractVersions.FeatureSchemaVersion,
//            ContractVersions.FeatureCodeVersion,
//            entityKey,
//            featureNames,
//            supervisedImputed,
//            presenceBits,
//            degraded
//        );

//        var unsupervised = new UnsupervisedFeatureView(
//            ContractVersions.FeatureSchemaVersion,
//            ContractVersions.FeatureCodeVersion,
//            entityKey,
//            featureNames,
//            unsupervisedVals,
//            unsupervisedReasons,
//            degraded
//        );

//        return (supervised, unsupervised);
//    }
//}

//using Anids.CanonicalEvents.Contracts;

//namespace Anids.CanonicalEvents.Features;

///// <summary>
///// Maintains sliding time-window state per flow/entity, evicts idle entities,
///// deduplicates cumulative flow snapshots to prevent byte double-counting,
///// and produces separate supervised and unsupervised feature views.
///// </summary>
//public sealed class StatefulFeatureEngine
//{
//    private readonly TimeSpan _windowSize;
//    private readonly Dictionary<string, List<CanonicalEvent>> _entityWindows = new(StringComparer.Ordinal);
//    private readonly Dictionary<string, (double MeanBytes, long Samples)> _entityBaselines = new(StringComparer.Ordinal);
//    private double _lastEntityBaselineMeanBytes;

//    public StatefulFeatureEngine(TimeSpan? windowSize = null)
//    {
//        _windowSize = windowSize ?? TimeSpan.FromMinutes(5);
//    }

//    public double CurrentBaselineMeanBytes => _lastEntityBaselineMeanBytes;

//    public int ActiveEntityCount => _entityWindows.Count;

//    public (SupervisedFeatureView Supervised, UnsupervisedFeatureView Unsupervised) UpdateAndExtract(CanonicalEvent ev)
//    {
//        var eventTimeUtc = ev.Time.EventTime.ToUniversalTime();
//        var cutoff = eventTimeUtc - _windowSize;

//        EvictExpiredEntities(cutoff);

//        var baseId = ev.Correlation.CommunityId ?? ev.Network.SrcIp ?? ev.EventId;
//        var entityKey = $"{baseId}|{ev.Correlation.ObservationDomain}";

//        if (!_entityWindows.TryGetValue(entityKey, out var windowEvents))
//        {
//            windowEvents = new List<CanonicalEvent>();
//            _entityWindows[entityKey] = windowEvents;
//        }

//        windowEvents.Add(ev);
//        windowEvents.RemoveAll(e => e.Time.EventTime.ToUniversalTime() < cutoff);

//        // Deduplicate cumulative snapshots/summaries per flow so repeated checkpoints are not double-counted.
//        var perFlowLatestBytes = windowEvents
//            .Where(e => e.Network.Accounting.L4PayloadBytes.HasValue)
//            .GroupBy(e => e.Correlation.NativeFlowId ?? e.EventId, StringComparer.Ordinal)
//            .Select(g => g.Max(e => e.Network.Accounting.L4PayloadBytes!.Value))
//            .ToList();

//        var hasBytes = perFlowLatestBytes.Count > 0;
//        var totalL4Bytes = hasBytes ? perFlowLatestBytes.Sum() : 0L;
//        var degraded = windowEvents.Any(e => e.Quality.CaptureDegraded);

//        _entityBaselines.TryGetValue(entityKey, out var baseline);

//        // Do not pollute the per-entity rolling baseline with capture-degraded observations.
//        if (hasBytes && !degraded)
//        {
//            baseline.Samples++;
//            baseline.MeanBytes += (totalL4Bytes - baseline.MeanBytes) / baseline.Samples;
//            _entityBaselines[entityKey] = baseline;
//        }

//        _lastEntityBaselineMeanBytes = baseline.MeanBytes;

//        var alertCount = windowEvents.Count(e => e.EventType == EventType.signature_alert);
//        var distinctTypes = windowEvents.Select(e => e.EventType).Distinct().Count();

//        var singleFv = FlowFeatureExtractor.Extract(ev);
//        var sniLen = singleFv.Values[2];

//        var featureNames = new[] { "window_l4_payload_bytes", "window_event_count", "window_alert_count", "distinct_event_types", "sni_len" };

//        var supervisedImputed = new double[]
//        {
//            hasBytes ? totalL4Bytes : 0.0,
//            windowEvents.Count,
//            alertCount,
//            distinctTypes,
//            sniLen ?? 0.0
//        };
//        var presenceBits = new int[]
//        {
//            hasBytes ? 1 : 0,
//            1,
//            1,
//            1,
//            sniLen.HasValue ? 1 : 0
//        };

//        var byteDelta = hasBytes ? (double?)(totalL4Bytes - baseline.MeanBytes) : null;
//        var unsupervisedVals = new double?[]
//        {
//            byteDelta,
//            windowEvents.Count,
//            alertCount,
//            distinctTypes,
//            sniLen
//        };
//        var unsupervisedReasons = new MissingReason[]
//        {
//            hasBytes ? MissingReason.valid : MissingReason.not_observed,
//            MissingReason.valid,
//            MissingReason.valid,
//            MissingReason.valid,
//            singleFv.ValidityReasons[2]
//        };

//        var supervised = new SupervisedFeatureView(
//            ContractVersions.FeatureSchemaVersion,
//            ContractVersions.FeatureCodeVersion,
//            entityKey,
//            featureNames,
//            supervisedImputed,
//            presenceBits,
//            degraded
//        );

//        var unsupervised = new UnsupervisedFeatureView(
//            ContractVersions.FeatureSchemaVersion,
//            ContractVersions.FeatureCodeVersion,
//            entityKey,
//            featureNames,
//            unsupervisedVals,
//            unsupervisedReasons,
//            degraded
//        );

//        return (supervised, unsupervised);
//    }

//    private void EvictExpiredEntities(DateTimeOffset cutoffUtc)
//    {
//        List<string>? toRemove = null;

//        foreach (var (key, events) in _entityWindows)
//        {
//            events.RemoveAll(e => e.Time.EventTime.ToUniversalTime() < cutoffUtc);
//            if (events.Count == 0)
//            {
//                toRemove ??= new List<string>();
//                toRemove.Add(key);
//            }
//        }

//        if (toRemove is not null)
//        {
//            foreach (var key in toRemove)
//                _entityWindows.Remove(key);
//        }
//    }
//}

using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Features;

public enum FeatureEntityGrain
{
    /// <summary>Aggregates all flows and observations per source host within an observation domain.</summary>
    Host = 0,

    /// <summary>Tracks each flow strictly by its flow identity (CommunityId/Seed/Protocol or Sensor/Epoch/NativeFlowId), never falling back to host IP.</summary>
    Flow = 1,

    /// <summary>Aggregates traffic between canonicalized source/destination host pairs within an observation domain.</summary>
    HostPair = 2
}

public sealed record StatefulFeatureEngineOptions
{
    public TimeSpan WindowSize { get; init; } = TimeSpan.FromMinutes(5);
    public TimeSpan BaselineTtl { get; init; } = TimeSpan.FromHours(1);
    public TimeSpan FlowOverlapTolerance { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan BaselineHalfLife { get; init; } = TimeSpan.FromMinutes(15);
    public TimeSpan MaxFutureClockSkew { get; init; } = TimeSpan.FromMinutes(5);
    public FeatureEntityGrain EntityGrain { get; init; } = FeatureEntityGrain.Host;
}

/// <summary>
/// Sliding-window feature engine. Per-entity windows and baselines, periodic eviction of idle
/// state (windows AND baselines), cumulative-flow de-duplication, time-decayed EWMA baselines,
/// future-clock-skew sweep protection, and a baseline delta computed BEFORE the current sample is added.
/// </summary>
public sealed class StatefulFeatureEngine
{
    private sealed class BaselineState
    {
        public double MeanBytes;
        public long Samples;
        public DateTimeOffset LastUpdatedUtc;
    }

    private const double MinSameTimestampAlpha = 0.1;

    private readonly TimeSpan _windowSize;
    private readonly TimeSpan _baselineTtl;
    private readonly TimeSpan _baselineHalfLife;
    private readonly TimeSpan _maxFutureClockSkew;
    private readonly TimeSpan _flowOverlapTolerance;
    private readonly FeatureEntityGrain _entityGrain;
    private readonly TimeSpan _sweepInterval;
    private readonly Dictionary<string, List<CanonicalEvent>> _entityWindows = new(StringComparer.Ordinal);
    private readonly Dictionary<string, BaselineState> _baselines = new(StringComparer.Ordinal);
    private DateTimeOffset _lastSweepUtc = DateTimeOffset.MinValue;

    public StatefulFeatureEngine(
        TimeSpan? windowSize = null,
        TimeSpan? baselineTtl = null,
        TimeSpan? flowOverlapTolerance = null)
        : this(new StatefulFeatureEngineOptions
        {
            WindowSize = windowSize ?? TimeSpan.FromMinutes(5),
            BaselineTtl = baselineTtl ?? TimeSpan.FromHours(1),
            FlowOverlapTolerance = flowOverlapTolerance ?? TimeSpan.FromSeconds(5)
        })
    {
    }

    public StatefulFeatureEngine(StatefulFeatureEngineOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.WindowSize, TimeSpan.Zero, nameof(options.WindowSize));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.BaselineTtl, TimeSpan.Zero, nameof(options.BaselineTtl));
        ArgumentOutOfRangeException.ThrowIfLessThan(options.FlowOverlapTolerance, TimeSpan.Zero, nameof(options.FlowOverlapTolerance));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.BaselineHalfLife, TimeSpan.Zero, nameof(options.BaselineHalfLife));
        ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxFutureClockSkew, TimeSpan.Zero, nameof(options.MaxFutureClockSkew));
        if (!Enum.IsDefined(options.EntityGrain))
            throw new ArgumentOutOfRangeException(nameof(options.EntityGrain), "Feature entity grain is undefined.");

        _windowSize = options.WindowSize;
        _baselineTtl = options.BaselineTtl;
        _flowOverlapTolerance = options.FlowOverlapTolerance;
        _baselineHalfLife = options.BaselineHalfLife;
        _maxFutureClockSkew = options.MaxFutureClockSkew;
        _entityGrain = options.EntityGrain;
        _sweepInterval = TimeSpan.FromTicks(Math.Max(_windowSize.Ticks / 2, TimeSpan.TicksPerSecond));
    }

    public FeatureEntityGrain EntityGrain => _entityGrain;

    public int ActiveEntityCount => _entityWindows.Count;
    public int BaselineCount => _baselines.Count;

    /// <summary>Looks up the current EWMA byte baseline for a specific entity key without relying on global last-entity state.</summary>
    public bool TryGetEntityBaselineMeanBytes(string entityKey, out double meanBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(entityKey);
        if (_baselines.TryGetValue(entityKey, out var state) && state.Samples > 0)
        {
            meanBytes = state.MeanBytes;
            return true;
        }

        meanBytes = 0.0;
        return false;
    }

    public (SupervisedFeatureView Supervised, UnsupervisedFeatureView Unsupervised) UpdateAndExtract(CanonicalEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);
        var eventTimeUtc = ev.Time.EventTime.ToUniversalTime();
        var ingestTimeUtc = ev.Time.IngestTime.ToUniversalTime();
        var maxAllowedClockUtc = SafeAdd(ingestTimeUtc, _maxFutureClockSkew);
        var effectiveClockUtc = eventTimeUtc > maxAllowedClockUtc ? maxAllowedClockUtc : eventTimeUtc;
        var cutoff = SafeSubtract(effectiveClockUtc, _windowSize);

        if (_lastSweepUtc == DateTimeOffset.MinValue ||
            (effectiveClockUtc > _lastSweepUtc && effectiveClockUtc - _lastSweepUtc >= _sweepInterval))
        {
            Sweep(effectiveClockUtc);
            _lastSweepUtc = effectiveClockUtc;
        }

        var entityKey = ResolveEntityKey(ev, _entityGrain);

        if (!_entityWindows.TryGetValue(entityKey, out var windowEvents))
        {
            windowEvents = new List<CanonicalEvent>();
            _entityWindows[entityKey] = windowEvents;
        }

        windowEvents.Add(ev);
        windowEvents.RemoveAll(e => e.Time.EventTime.ToUniversalTime() < cutoff);

        // Cumulative snapshots/summaries of one flow must not be summed: deduplicate across sensors
        // by (CommunityId, Seed, ObservationDomain, IpProtocol) with temporal complete-linkage clustering.
        var (hasBytes, totalL4Bytes) = ComputeWindowL4Bytes(windowEvents);
        var degraded = windowEvents.Any(e => e.Quality.CaptureDegraded);

        // Delta uses the baseline as it was BEFORE this sample (no self-leakage, no fake 0 on first event).
        _baselines.TryGetValue(entityKey, out var baseline);
        var priorSamples = baseline?.Samples ?? 0;
        var priorMean = baseline?.MeanBytes ?? 0.0;

        double? byteDelta = hasBytes && priorSamples > 0 ? totalL4Bytes - priorMean : null;
        var byteDeltaReason =
            !hasBytes ? MissingReason.not_observed :
            priorSamples == 0 ? MissingReason.not_yet_available :
            MissingReason.valid;

        // Never pollute the baseline with capture-degraded observations.
        // Uses time-decayed EWMA so the baseline adapts to traffic drift instead of freezing after many samples.
        if (hasBytes && !degraded)
        {
            baseline ??= _baselines[entityKey] = new BaselineState();
            if (baseline.Samples == 0)
            {
                baseline.MeanBytes = totalL4Bytes;
                baseline.Samples = 1;
                baseline.LastUpdatedUtc = effectiveClockUtc;
            }
            else
            {
                var elapsedSeconds = (effectiveClockUtc - baseline.LastUpdatedUtc).TotalSeconds;
                var alpha = elapsedSeconds > 0
                    ? 1.0 - Math.Pow(0.5, elapsedSeconds / _baselineHalfLife.TotalSeconds)
                    : MinSameTimestampAlpha;
                baseline.MeanBytes = (1.0 - alpha) * baseline.MeanBytes + alpha * totalL4Bytes;
                baseline.Samples++;
                if (effectiveClockUtc > baseline.LastUpdatedUtc)
                    baseline.LastUpdatedUtc = effectiveClockUtc;
            }
        }

        var alertCount = windowEvents.Count(e => e.EventType == EventType.signature_alert);
        var distinctTypes = windowEvents.Select(e => e.EventType).Distinct().Count();

        var singleFv = FlowFeatureExtractor.Extract(ev);
        var sniLen = singleFv.Values[2];

        var featureNames = new[] { "window_l4_payload_bytes", "window_event_count", "window_alert_count", "distinct_event_types", "sni_len" };

        var supervisedImputed = new double[]
        {
            hasBytes ? totalL4Bytes : 0.0,
            windowEvents.Count,
            alertCount,
            distinctTypes,
            sniLen ?? 0.0
        };
        var presenceBits = new int[] { hasBytes ? 1 : 0, 1, 1, 1, sniLen.HasValue ? 1 : 0 };

        var unsupervisedVals = new double?[] { byteDelta, windowEvents.Count, alertCount, distinctTypes, sniLen };
        var unsupervisedReasons = new MissingReason[]
        {
            byteDeltaReason,
            MissingReason.valid,
            MissingReason.valid,
            MissingReason.valid,
            singleFv.ValidityReasons[2]
        };

        var supervised = new SupervisedFeatureView(
            ContractVersions.FeatureSchemaVersion, ContractVersions.FeatureCodeVersion,
            entityKey, featureNames, supervisedImputed, presenceBits, degraded);

        var unsupervised = new UnsupervisedFeatureView(
            ContractVersions.FeatureSchemaVersion, ContractVersions.FeatureCodeVersion,
            entityKey, featureNames, unsupervisedVals, unsupervisedReasons, degraded);

        return (supervised, unsupervised);
    }

    private static string ResolveEntityKey(CanonicalEvent ev, FeatureEntityGrain grain)
    {
        var domain = ev.Correlation.ObservationDomain;

        switch (grain)
        {
            case FeatureEntityGrain.Host:
                return ResolveHostKey(ev, domain);

            case FeatureEntityGrain.HostPair:
                if (!string.IsNullOrWhiteSpace(ev.Network.SrcIp) && !string.IsNullOrWhiteSpace(ev.Network.DstIp))
                {
                    var a = ev.Network.SrcIp;
                    var b = ev.Network.DstIp;
                    return StringComparer.Ordinal.Compare(a, b) <= 0
                        ? $"pair:{a}<->{b}|{domain}"
                        : $"pair:{b}<->{a}|{domain}";
                }
                return ResolveHostKey(ev, domain);

            case FeatureEntityGrain.Flow:
                if (!string.IsNullOrWhiteSpace(ev.Correlation.CommunityId))
                {
                    return $"flow:{ev.Correlation.CommunityId}|seed-{ev.Correlation.CommunityIdSeed}|{ev.Network.IpProtocol.ToLowerInvariant()}|{domain}";
                }

                if (!string.IsNullOrWhiteSpace(ev.Correlation.NativeFlowId))
                {
                    return $"flow-native:{ev.Source.SensorId}|{ev.Source.SensorEpoch}|{ev.Correlation.NativeFlowId}|{domain}";
                }

                return $"event:{ev.EventId}|{domain}";

            default:
                throw new ArgumentOutOfRangeException(nameof(grain), grain, "Unsupported feature entity grain.");
        }
    }

    private static string ResolveHostKey(CanonicalEvent ev, string domain)
    {
        if (!string.IsNullOrWhiteSpace(ev.Network.SrcIp))
            return $"host:{ev.Network.SrcIp}|{domain}";

        if (ev.Payload is EndpointSocketPayload ep && !string.IsNullOrWhiteSpace(ep.HostId))
            return $"host-id:{ep.HostId}|{domain}";

        if (!string.IsNullOrWhiteSpace(ev.Source.SensorId))
            return $"sensor:{ev.Source.SensorId}|{domain}";

        return $"event:{ev.EventId}|{domain}";
    }

    private sealed record FlowObservation(
        string SensorId,
        string SensorEpoch,
        string? NativeFlowId,
        DateTimeOffset StartUtc,
        DateTimeOffset EndUtc,
        long MaxBytes);

    private (bool HasBytes, long TotalL4Bytes) ComputeWindowL4Bytes(List<CanonicalEvent> windowEvents)
    {
        var eventsWithBytes = windowEvents
            .Where(e => e.Network.Accounting.L4PayloadBytes.HasValue)
            .ToList();

        if (eventsWithBytes.Count == 0)
            return (false, 0L);

        long totalBytes = 0;

        // 1. Events without CommunityId:
        //    - NativeFlowId == null/whitespace: group by (SensorId, SensorEpoch, EventId).
        //    - NativeFlowId present: group by (SensorId, SensorEpoch, NativeFlowId), isolate invalid intervals,
        //      and apply temporal complete-linkage clustering with _flowOverlapTolerance.
        var noCidEvents = eventsWithBytes
            .Where(e => string.IsNullOrWhiteSpace(e.Correlation.CommunityId))
            .ToList();

        foreach (var group in noCidEvents
                     .Where(e => string.IsNullOrWhiteSpace(e.Correlation.NativeFlowId))
                     .GroupBy(e => (e.Source.SensorId, e.Source.SensorEpoch, e.EventId)))
        {
            totalBytes += group.Max(e => e.Network.Accounting.L4PayloadBytes!.Value);
        }

        foreach (var group in noCidEvents
                     .Where(e => !string.IsNullOrWhiteSpace(e.Correlation.NativeFlowId))
                     .GroupBy(e => (e.Source.SensorId, e.Source.SensorEpoch, NativeFlowId: e.Correlation.NativeFlowId!)))
        {
            var validItems = new List<(CanonicalEvent Event, DateTimeOffset StartUtc, DateTimeOffset EndUtc)>();
            foreach (var ev in group)
            {
                var (startUtc, endUtc, isValid) = ExtractFlowInterval(ev);
                if (!isValid)
                    totalBytes += ev.Network.Accounting.L4PayloadBytes!.Value;
                else
                    validItems.Add((ev, startUtc, endUtc));
            }

            foreach (var cluster in ClusterByTemporalCompleteLinkage(validItems, _flowOverlapTolerance))
                totalBytes += cluster.Max(x => x.Event.Network.Accounting.L4PayloadBytes!.Value);
        }

        // 2. Events with CommunityId: partition by (CommunityId, CommunityIdSeed, ObservationDomain, IpProtocol).
        var cidPartitions = eventsWithBytes
            .Where(e => !string.IsNullOrWhiteSpace(e.Correlation.CommunityId))
            .GroupBy(e => (
                Cid: e.Correlation.CommunityId!,
                Seed: e.Correlation.CommunityIdSeed,
                Domain: e.Correlation.ObservationDomain,
                Proto: e.Network.IpProtocol.ToLowerInvariant()));

        foreach (var partition in cidPartitions)
        {
            var validEvents = new List<(CanonicalEvent Event, DateTimeOffset StartUtc, DateTimeOffset EndUtc)>();
            foreach (var ev in partition)
            {
                var (startUtc, endUtc, isValid) = ExtractFlowInterval(ev);
                if (!isValid)
                {
                    // Invalid interval (End < Start): never swap and never merge cross-sensor; retain bytes standalone.
                    totalBytes += ev.Network.Accounting.L4PayloadBytes!.Value;
                }
                else
                {
                    validEvents.Add((ev, startUtc, endUtc));
                }
            }

            if (validEvents.Count == 0)
                continue;

            var observations = new List<FlowObservation>();

            // 2a. Per-sensor pre-collapse for valid events sharing (SensorId, SensorEpoch, NativeFlowId)
            // using complete-linkage temporal overlap so reused NativeFlowIds beyond tolerance stay separate.
            var withNativeIdGroups = validEvents
                .Where(x => !string.IsNullOrWhiteSpace(x.Event.Correlation.NativeFlowId))
                .GroupBy(x => (
                    x.Event.Source.SensorId,
                    x.Event.Source.SensorEpoch,
                    NativeFlowId: x.Event.Correlation.NativeFlowId!));

            foreach (var group in withNativeIdGroups)
            {
                foreach (var pre in ClusterByTemporalCompleteLinkage(group, _flowOverlapTolerance))
                {
                    var minStart = pre.Min(x => x.StartUtc);
                    var maxEnd = pre.Max(x => x.EndUtc);
                    var maxBytes = pre.Max(x => x.Event.Network.Accounting.L4PayloadBytes!.Value);
                    observations.Add(new FlowObservation(
                        group.Key.SensorId,
                        group.Key.SensorEpoch,
                        group.Key.NativeFlowId,
                        minStart,
                        maxEnd,
                        maxBytes));
                }
            }

            // Valid events without NativeFlowId become standalone observations before cross-sensor clustering.
            foreach (var item in validEvents.Where(x => string.IsNullOrWhiteSpace(x.Event.Correlation.NativeFlowId)))
            {
                observations.Add(new FlowObservation(
                    item.Event.Source.SensorId,
                    item.Event.Source.SensorEpoch,
                    NativeFlowId: null,
                    item.StartUtc,
                    item.EndUtc,
                    item.Event.Network.Accounting.L4PayloadBytes!.Value));
            }

            // 2b. Cross-sensor / cross-epoch conservative complete-linkage clustering.
            observations.Sort((a, b) =>
            {
                var cmp = a.StartUtc.CompareTo(b.StartUtc);
                if (cmp != 0) return cmp;
                cmp = a.EndUtc.CompareTo(b.EndUtc);
                if (cmp != 0) return cmp;
                cmp = StringComparer.Ordinal.Compare(a.SensorId, b.SensorId);
                if (cmp != 0) return cmp;
                cmp = StringComparer.Ordinal.Compare(a.SensorEpoch, b.SensorEpoch);
                if (cmp != 0) return cmp;
                return StringComparer.Ordinal.Compare(a.NativeFlowId ?? string.Empty, b.NativeFlowId ?? string.Empty);
            });

            var clusters = new List<List<FlowObservation>>();
            foreach (var obs in observations)
            {
                var matching = clusters
                    .Where(c => c.All(m => AreSameFlow(obs, m, _flowOverlapTolerance)))
                    .ToList();

                if (matching.Count == 1)
                    matching[0].Add(obs);
                else
                    clusters.Add(new List<FlowObservation> { obs });
            }

            foreach (var cluster in clusters)
                totalBytes += cluster.Max(o => o.MaxBytes);
        }

        return (true, totalBytes);
    }

    private static List<List<(CanonicalEvent Event, DateTimeOffset StartUtc, DateTimeOffset EndUtc)>> ClusterByTemporalCompleteLinkage(
        IEnumerable<(CanonicalEvent Event, DateTimeOffset StartUtc, DateTimeOffset EndUtc)> items,
        TimeSpan tolerance)
    {
        var ordered = items
            .OrderBy(x => x.StartUtc)
            .ThenBy(x => x.EndUtc)
            .ThenBy(x => x.Event.EventId, StringComparer.Ordinal)
            .ToList();

        var clusters = new List<List<(CanonicalEvent Event, DateTimeOffset StartUtc, DateTimeOffset EndUtc)>>();
        foreach (var item in ordered)
        {
            var matching = clusters
                .Where(c => c.All(m => IntervalOverlapsWithTolerance(item.StartUtc, item.EndUtc, m.StartUtc, m.EndUtc, tolerance)))
                .ToList();

            if (matching.Count == 1)
                matching[0].Add(item);
            else
                clusters.Add(new List<(CanonicalEvent, DateTimeOffset, DateTimeOffset)> { item });
        }

        return clusters;
    }

    private static (DateTimeOffset StartUtc, DateTimeOffset EndUtc, bool IsValid) ExtractFlowInterval(CanonicalEvent e)
    {
        var evTime = e.Time.EventTime.ToUniversalTime();

        if (e.Payload is FlowSnapshotPayload snap)
        {
            var start = snap.FlowStartTime.ToUniversalTime();
            var end = snap.LastSeenTime.ToUniversalTime();
            return end < start ? (start, end, false) : (start, end, true);
        }

        if (e.Payload is FlowSummaryPayload sum)
        {
            if (sum.FlowStartTime.HasValue && sum.FlowEndTime.HasValue)
            {
                var start = sum.FlowStartTime.Value.ToUniversalTime();
                var end = sum.FlowEndTime.Value.ToUniversalTime();
                return end < start ? (start, end, false) : (start, end, true);
            }

            if (sum.FlowStartTime.HasValue)
            {
                var start = sum.FlowStartTime.Value.ToUniversalTime();
                return evTime < start ? (start, evTime, false) : (start, evTime, true);
            }

            if (sum.FlowEndTime.HasValue)
            {
                var end = sum.FlowEndTime.Value.ToUniversalTime();
                return (end, end, true);
            }

            return (evTime, evTime, true);
        }

        return (evTime, evTime, true);
    }

    private static bool AreSameFlow(FlowObservation a, FlowObservation b, TimeSpan tolerance)
    {
        // Same sensor + same epoch with two different nonblank NativeFlowIds => distinct sessions.
        if (string.Equals(a.SensorId, b.SensorId, StringComparison.Ordinal) &&
            string.Equals(a.SensorEpoch, b.SensorEpoch, StringComparison.Ordinal) &&
            a.NativeFlowId is not null &&
            b.NativeFlowId is not null &&
            !string.Equals(a.NativeFlowId, b.NativeFlowId, StringComparison.Ordinal))
        {
            return false;
        }

        return IntervalOverlapsWithTolerance(a.StartUtc, a.EndUtc, b.StartUtc, b.EndUtc, tolerance);
    }

    private static bool IntervalOverlapsWithTolerance(
        DateTimeOffset aStart,
        DateTimeOffset aEnd,
        DateTimeOffset bStart,
        DateTimeOffset bEnd,
        TimeSpan tolerance)
    {
        var toleranceTicks = tolerance.Ticks;
        var aStartsBeforeBEnds = aStart <= bEnd || (aStart.UtcTicks - bEnd.UtcTicks) <= toleranceTicks;
        var bStartsBeforeAEnds = bStart <= aEnd || (bStart.UtcTicks - aEnd.UtcTicks) <= toleranceTicks;
        return aStartsBeforeBEnds && bStartsBeforeAEnds;
    }

    private void Sweep(DateTimeOffset nowUtc)
    {
        var windowCutoff = SafeSubtract(nowUtc, _windowSize);
        List<string>? emptyEntities = null;

        foreach (var (key, events) in _entityWindows)
        {
            events.RemoveAll(e => e.Time.EventTime.ToUniversalTime() < windowCutoff);
            if (events.Count == 0)
                (emptyEntities ??= new List<string>()).Add(key);
        }
        if (emptyEntities is not null)
            foreach (var key in emptyEntities) _entityWindows.Remove(key);

        var baselineCutoff = SafeSubtract(nowUtc, _baselineTtl);
        List<string>? staleBaselines = null;
        foreach (var (key, state) in _baselines)
            if (state.LastUpdatedUtc < baselineCutoff)
                (staleBaselines ??= new List<string>()).Add(key);
        if (staleBaselines is not null)
            foreach (var key in staleBaselines) _baselines.Remove(key);
    }

    private static DateTimeOffset SafeSubtract(DateTimeOffset timestamp, TimeSpan delta)
    {
        var ticks = timestamp.UtcTicks - delta.Ticks;
        return ticks <= DateTimeOffset.MinValue.UtcTicks
            ? DateTimeOffset.MinValue
            : new DateTimeOffset(ticks, TimeSpan.Zero);
    }

    private static DateTimeOffset SafeAdd(DateTimeOffset timestamp, TimeSpan delta)
    {
        var ticks = timestamp.UtcTicks + delta.Ticks;
        return ticks >= DateTimeOffset.MaxValue.UtcTicks
            ? DateTimeOffset.MaxValue
            : new DateTimeOffset(ticks, TimeSpan.Zero);
    }
}
