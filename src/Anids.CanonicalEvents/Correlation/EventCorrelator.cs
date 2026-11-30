using System.Globalization;
using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Correlation;

public static class EventCorrelator
{
    public static IReadOnlyDictionary<string, IReadOnlyList<CanonicalEvent>> GroupBySafeCorrelationKey(
        IEnumerable<CanonicalEvent> events,
        TimeSpan timeWindow)
    {
        var maxGap = timeWindow > TimeSpan.Zero ? timeWindow : TimeSpan.FromSeconds(1);
        var result = new Dictionary<string, IReadOnlyList<CanonicalEvent>>(StringComparer.Ordinal);

        // 1. Group first by Community ID + Seed + Observation Domain + IP Protocol
        var partitions = events
            .GroupBy(ev => new
            {
                Cid = ev.Correlation.CommunityId ?? $"uncorrelated:{ev.EventId}",
                Seed = ev.Correlation.CommunityIdSeed,
                Domain = ev.Correlation.ObservationDomain,
                Proto = ev.Network.IpProtocol.ToLowerInvariant()
            });

        // 2. Split each partition into bounded event-time windows (avoids fixed-bucket boundary splits)
        foreach (var partition in partitions)
        {
            var ordered = partition.OrderBy(e => e.Time.EventTime).ToList();
            var windowIndex = 0;
            var currentGroup = new List<CanonicalEvent> { ordered[0] };

            for (var i = 1; i < ordered.Count; i++)
            {
                var gap = ordered[i].Time.EventTime - ordered[i - 1].Time.EventTime;
                if (gap > maxGap)
                {
                    var key = BuildKey(partition.Key.Cid, partition.Key.Seed, partition.Key.Domain, partition.Key.Proto, windowIndex++);
                    result[key] = currentGroup;
                    currentGroup = new List<CanonicalEvent>();
                }
                currentGroup.Add(ordered[i]);
            }

            var finalKey = BuildKey(partition.Key.Cid, partition.Key.Seed, partition.Key.Domain, partition.Key.Proto, windowIndex);
            result[finalKey] = currentGroup;
        }

        return result;
    }

    private static string BuildKey(string cid, ushort seed, string domain, string proto, int windowIndex) =>
        string.Create(CultureInfo.InvariantCulture, $"{cid}|seed-{seed}|{domain}|{proto}|win-{windowIndex}");
}