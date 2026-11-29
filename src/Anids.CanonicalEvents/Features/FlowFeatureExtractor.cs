using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Features;

public static class FlowFeatureExtractor
{
    private static readonly string[] Names = ["l4_payload_bytes", "packets", "sni_len", "ja4_present", "l3_bytes"];

    public static FeatureVectorWithValidity Extract(CanonicalEvent ev)
    {
        var acc = ev.Network.Accounting;
        var reasons = ev.Quality.MissingReasons;

        string? sni = ev.Payload switch
        {
            FlowSnapshotPayload fs => fs.Sni,
            TlsObservationPayload tls => tls.Sni,
            _ => null
        };

        string? ja4 = ev.Payload switch
        {
            FlowSnapshotPayload fs => fs.Ja4,
            TlsObservationPayload tls => tls.Ja4,
            _ => null
        };

        var specs = new (double? Value, MissingReason FallbackReason)[]
        {
            (acc.L4PayloadBytes.HasValue ? acc.L4PayloadBytes.Value : null,
                reasons.GetValueOrDefault("l4_payload_bytes", MissingReason.not_observed)),
            (acc.Packets.HasValue ? acc.Packets.Value : null,
                reasons.GetValueOrDefault("packets", MissingReason.not_observed)),
            (sni is not null ? sni.Length : null,
                reasons.GetValueOrDefault("sni", MissingReason.not_applicable)),
            (ja4 is not null ? (ja4.Length > 0 ? 1.0 : 0.0) : null,
                reasons.GetValueOrDefault("ja4", MissingReason.not_applicable)),
            (acc.L3Bytes.HasValue ? acc.L3Bytes.Value : null,
                reasons.GetValueOrDefault("l3_bytes", MissingReason.not_observed))
        };

        var values = new List<double?>(specs.Length);
        var validityReasons = new List<MissingReason>(specs.Length);
        var mask = new List<bool>(specs.Length);

        foreach (var (value, fallback) in specs)
        {
            if (value.HasValue)
            {
                values.Add(value.Value);
                validityReasons.Add(MissingReason.valid);
                mask.Add(true);
            }
            else
            {
                values.Add(null);
                validityReasons.Add(fallback);
                mask.Add(false);
            }
        }

        return new FeatureVectorWithValidity(
            ContractVersions.FeatureSchemaVersion,
            ContractVersions.FeatureCodeVersion,
            ev.EventId,
            ev.Correlation.CommunityId,
            Names,
            values,
            validityReasons,
            mask,
            ev.Quality.CaptureDegraded
        );
    }
}