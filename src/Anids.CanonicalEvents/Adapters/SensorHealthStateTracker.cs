using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Adapters;

/// <summary>
/// Pipeline-hosted stateful tracker for per-(SensorId, SensorEpoch) health drop deltas and degradation propagation.
/// Keeps <see cref="SensorHealthAdapter"/> completely pure/stateless while converting cumulative counters
/// (e.g., Suricata <c>stats.capture.kernel_drops</c> in default <c>deltas: no</c> mode) into per-interval deltas
/// and propagating active degradation onto subsequent events from the same sensor within a bounded TTL window.
/// </summary>
internal sealed class SensorHealthStateTracker
{
    public static readonly TimeSpan DefaultDegradationTtl = TimeSpan.FromMinutes(5);

    private sealed class SensorState
    {
        public long? LastCumulativePacketsDropped;
        public long? LastCumulativeCaptureDrops;
        public bool IsDegraded;
        public string? HealthEpoch;
        public DateTimeOffset LastHealthEventTimeUtc;
    }

    private readonly object _lock = new();
    private readonly TimeSpan _degradationTtl;
    private readonly Dictionary<(string SensorId, string SensorEpoch), SensorState> _states = new();

    public SensorHealthStateTracker(TimeSpan? degradationTtl = null)
    {
        var ttl = degradationTtl ?? DefaultDegradationTtl;
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ttl, TimeSpan.Zero, nameof(degradationTtl));
        _degradationTtl = ttl;
    }

    public CanonicalEvent Apply(CanonicalEvent canonical)
    {
        var key = (canonical.Source.SensorId, canonical.Source.SensorEpoch);
        var eventTimeUtc = canonical.Time.EventTime.ToUniversalTime();

        lock (_lock)
        {
            if (canonical.Payload is SensorHealthPayload health)
            {
                if (!_states.TryGetValue(key, out var state))
                {
                    state = new SensorState();
                    _states[key] = state;
                }

                long? deltaPkts = ComputeDelta(health.PacketsDropped, ref state.LastCumulativePacketsDropped);
                long? deltaCap = ComputeDelta(health.CaptureDrops, ref state.LastCumulativeCaptureDrops);

                var degraded = (deltaPkts > 0) || (deltaCap > 0);
                var updatedState = degraded
                    ? "degraded"
                    : (deltaPkts is null && deltaCap is null ? "unknown" : "healthy");

                state.IsDegraded = degraded;
                state.HealthEpoch = health.SensorHealthEpoch;
                state.LastHealthEventTimeUtc = eventTimeUtc;

                if (updatedState == health.HealthState && degraded == canonical.Quality.CaptureDegraded)
                    return canonical;

                return canonical with
                {
                    Payload = health with { HealthState = updatedState },
                    Quality = canonical.Quality with { CaptureDegraded = degraded }
                };
            }

            if (_states.TryGetValue(key, out var existing) &&
                existing.IsDegraded &&
                eventTimeUtc >= existing.LastHealthEventTimeUtc &&
                (eventTimeUtc - existing.LastHealthEventTimeUtc) <= _degradationTtl)
            {
                if (!canonical.Quality.CaptureDegraded ||
                    (canonical.Quality.SensorHealthEpoch is null && existing.HealthEpoch is not null))
                {
                    return canonical with
                    {
                        Quality = canonical.Quality with
                        {
                            CaptureDegraded = true,
                            SensorHealthEpoch = canonical.Quality.SensorHealthEpoch ?? existing.HealthEpoch
                        }
                    };
                }
            }

            return canonical;
        }
    }

    private static long? ComputeDelta(long? current, ref long? previous)
    {
        if (!current.HasValue)
            return null;

        long delta;
        if (!previous.HasValue)
        {
            delta = current.Value;
        }
        else if (current.Value >= previous.Value)
        {
            delta = current.Value - previous.Value;
        }
        else
        {
            // Counter reset within the same SensorEpoch: treat current value as drops since reset.
            delta = current.Value;
        }

        previous = current.Value;
        return delta;
    }
}
