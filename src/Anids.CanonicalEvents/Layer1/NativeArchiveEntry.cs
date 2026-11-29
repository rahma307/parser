//using System.Security.Cryptography;
//using System.Text;
//using System.Text.Json;

//namespace Anids.CanonicalEvents.Layer1;

///// <summary>
///// Immutable Layer 1 archive record preserving original sensor output,
///// provenance metadata, and a tamper-evident SHA-256 content hash.
///// </summary>
//public sealed record NativeArchiveEntry(
//    string RawRecordRef,
//    string RawRecordHash,
//    string SensorId,
//    string SensorEpoch,
//    string SensorProduct,
//    string SensorVersion,
//    string SensorConfigHash,
//    string ObservationPoint,
//    string? NativeRecordId,
//    DateTimeOffset ArchivedAtUtc,
//    string RawJson
//)
//{
//    public JsonDocument ParsePayload() => JsonDocument.Parse(RawJson);

//    public bool VerifyIntegrity()
//    {
//        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(RawJson));
//        var computed = $"sha256:{Convert.ToHexString(hashBytes).ToLowerInvariant()}";
//        return string.Equals(RawRecordHash, computed, StringComparison.Ordinal);
//    }
//}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Anids.CanonicalEvents.Layer1;

/// <summary>
/// Immutable Layer 1 archive record preserving original sensor output, provenance metadata,
/// a SHA-256 content hash, and (new) a hash-chain link to the previous record.
/// The three chain fields are optional so legacy NDJSON lines (written before the chain existed) still load.
/// </summary>
public sealed record NativeArchiveEntry(
    string RawRecordRef,
    string RawRecordHash,
    string SensorId,
    string SensorEpoch,
    string SensorProduct,
    string SensorVersion,
    string SensorConfigHash,
    string ObservationPoint,
    string? NativeRecordId,
    DateTimeOffset ArchivedAtUtc,
    string RawJson,
    long Sequence = 0,
    string? PreviousChainHash = null,
    string? ChainHash = null
)
{
    [JsonIgnore]
    public bool IsChained => ChainHash is not null;

    public JsonDocument ParsePayload() => JsonDocument.Parse(RawJson);

    public bool VerifyIntegrity()
    {
        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(RawJson));
        var computed = $"sha256:{Convert.ToHexString(hashBytes).ToLowerInvariant()}";
        return string.Equals(RawRecordHash, computed, StringComparison.Ordinal);
    }
}