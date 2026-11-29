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

/// <summary>
/// Sliding-window feature engine. Per-entity windows and baselines, periodic eviction of idle
/// state (windows AND baselines), cumulative-flow de-duplication, and a baseline delta that is
/// computed against the baseline BEFORE the current sample is added.
/// </summary>
public sealed class StatefulFeatureEngine
{
    private sealed class BaselineState
    {
        public double MeanBytes;
        public long Samples;
        public DateTimeOffset LastUpdatedUtc;
    }

    private readonly TimeSpan _windowSize;
    private readonly TimeSpan _baselineTtl;
    private readonly TimeSpan _sweepInterval;
    private readonly Dictionary<string, List<CanonicalEvent>> _entityWindows = new(StringComparer.Ordinal);
    private readonly Dictionary<string, BaselineState> _baselines = new(StringComparer.Ordinal);
    private DateTimeOffset _lastSweepUtc = DateTimeOffset.MinValue;
    private double _lastBaselineMeanBytes;

    public StatefulFeatureEngine(TimeSpan? windowSize = null, TimeSpan? baselineTtl = null)
    {
        _windowSize = windowSize ?? TimeSpan.FromMinutes(5);
        _baselineTtl = baselineTtl ?? TimeSpan.FromHours(1);
        _sweepInterval = TimeSpan.FromTicks(Math.Max(_windowSize.Ticks / 2, TimeSpan.TicksPerSecond));
    }

    /// <summary>Baseline mean of the entity processed most recently (kept for demo/back-compat).</summary>
    public double CurrentBaselineMeanBytes => _lastBaselineMeanBytes;

    public int ActiveEntityCount => _entityWindows.Count;
    public int BaselineCount => _baselines.Count;

    public (SupervisedFeatureView Supervised, UnsupervisedFeatureView Unsupervised) UpdateAndExtract(CanonicalEvent ev)
    {
        var eventTimeUtc = ev.Time.EventTime.ToUniversalTime();
        var cutoff = eventTimeUtc - _windowSize;

        if (_lastSweepUtc == DateTimeOffset.MinValue || eventTimeUtc - _lastSweepUtc >= _sweepInterval)
        {
            Sweep(eventTimeUtc);
            _lastSweepUtc = eventTimeUtc;
        }

        var baseId = ev.Correlation.CommunityId ?? ev.Network.SrcIp ?? ev.EventId;
        var entityKey = $"{baseId}|{ev.Correlation.ObservationDomain}";

        if (!_entityWindows.TryGetValue(entityKey, out var windowEvents))
        {
            windowEvents = new List<CanonicalEvent>();
            _entityWindows[entityKey] = windowEvents;
        }

        windowEvents.Add(ev);
        windowEvents.RemoveAll(e => e.Time.EventTime.ToUniversalTime() < cutoff);

        // Cumulative snapshots/summaries of one flow must not be summed: keep the latest (max) per flow.
        // Flow identity = community_id (+domain) when available, so the same flow seen by two sensors
        // (Zeek uid vs Suricata flow_id) is counted once; otherwise sensor + native flow id.
        var perFlowBytes = windowEvents
            .Where(e => e.Network.Accounting.L4PayloadBytes.HasValue)
            .GroupBy(FlowKey, StringComparer.Ordinal)
            .Select(g => g.Max(e => e.Network.Accounting.L4PayloadBytes!.Value))
            .ToList();

        var hasBytes = perFlowBytes.Count > 0;
        var totalL4Bytes = hasBytes ? perFlowBytes.Sum() : 0L;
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
        if (hasBytes && !degraded)
        {
            baseline ??= _baselines[entityKey] = new BaselineState();
            baseline.Samples++;
            baseline.MeanBytes += (totalL4Bytes - baseline.MeanBytes) / baseline.Samples;
            baseline.LastUpdatedUtc = eventTimeUtc;
        }
        _lastBaselineMeanBytes = baseline?.MeanBytes ?? 0.0;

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

    //private static string FlowKey(CanonicalEvent e) =>
    //    !string.IsNullOrEmpty(e.Correlation.CommunityId)
    //        ? $"cid:{e.Correlation.CommunityId}|{e.Correlation.ObservationDomain}"
    //        : $"{e.Source.SensorId}|{e.Correlation.NativeFlowId ?? e.EventId}";


    private static string FlowKey(CanonicalEvent e) =>
        !string.IsNullOrWhiteSpace(e.Correlation.NativeFlowId)
            ? $"{e.Source.SensorId}|{e.Correlation.NativeFlowId}"
            : $"{e.Source.SensorId}|{e.EventId}";

    private void Sweep(DateTimeOffset nowUtc)
    {
        var windowCutoff = nowUtc - _windowSize;
        List<string>? emptyEntities = null;

        foreach (var (key, events) in _entityWindows)
        {
            events.RemoveAll(e => e.Time.EventTime.ToUniversalTime() < windowCutoff);
            if (events.Count == 0)
                (emptyEntities ??= new List<string>()).Add(key);
        }
        if (emptyEntities is not null)
            foreach (var key in emptyEntities) _entityWindows.Remove(key);

        var baselineCutoff = nowUtc - _baselineTtl;
        List<string>? staleBaselines = null;
        foreach (var (key, state) in _baselines)
            if (state.LastUpdatedUtc < baselineCutoff)
                (staleBaselines ??= new List<string>()).Add(key);
        if (staleBaselines is not null)
            foreach (var key in staleBaselines) _baselines.Remove(key);
    }
}
