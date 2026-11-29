using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Anids.CanonicalEvents.Layer1;

/// <summary>A point on the chain: sequence number plus the chain hash at that sequence.</summary>
public sealed record ChainPoint(long Sequence, string ChainHash);

public sealed record ChainVerificationResult(
    bool IsValid,
    int ChainedEntries,
    int LegacyEntries,
    string? BrokenAtRef,
    string? Error,
    ChainPoint? Head);

/// <summary>
/// Hash chain over Layer 1 records. chain_hash(n) = SHA-256(chain_hash(n-1) || sequence || ref || content hash || provenance || archived time).
/// Detects modification, deletion, insertion and reordering. Truncating the TAIL is only detectable
/// when the verifier holds the latest head (<see cref="ChainPoint"/>) from somewhere the attacker cannot write.
/// </summary>
public static class ArchiveChain
{
    public const string Genesis = "genesis";

    public static string ComputeHash(NativeArchiveEntry e, string previous)
    {
        var fields = new[]
        {
            previous,
            e.Sequence.ToString(CultureInfo.InvariantCulture),
            e.RawRecordRef,
            e.RawRecordHash,
            e.SensorId,
            e.SensorEpoch,
            e.SensorProduct,
            e.SensorVersion,
            e.SensorConfigHash,
            e.ObservationPoint,
            e.NativeRecordId ?? "\u0000null",
            e.ArchivedAtUtc.UtcTicks.ToString(CultureInfo.InvariantCulture)
        };

        var sb = new StringBuilder();
        foreach (var f in fields)
            sb.Append(f.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(f).Append('|'); // length-prefixed: no ambiguity

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return $"sha256:{Convert.ToHexString(hash).ToLowerInvariant()}";
    }

    public static NativeArchiveEntry Seal(NativeArchiveEntry entry, long sequence, string previousChainHash)
    {
        var linked = entry with { Sequence = sequence, PreviousChainHash = previousChainHash };
        return linked with { ChainHash = ComputeHash(linked, previousChainHash) };
    }

    public static ChainVerificationResult Verify(
        IReadOnlyList<NativeArchiveEntry> entries,
        ChainPoint? anchor = null,
        ChainPoint? expectedHead = null)
    {
        var legacy = 0;
        var chained = new List<NativeArchiveEntry>();
        var expectedPrev = anchor?.ChainHash ?? Genesis;
        long? expectedSeq = anchor is null ? null : anchor.Sequence + 1;

        ChainVerificationResult Fail(string reference, string error) =>
            new(false, chained.Count, legacy, reference, error, HeadOf(chained));

        foreach (var e in entries)
        {
            if (!e.VerifyIntegrity())
                return Fail(e.RawRecordRef, "record content does not match its content hash");

            if (!e.IsChained)
            {
                if (chained.Count > 0)
                    return Fail(e.RawRecordRef, "unchained record found after chained records");
                legacy++;
                continue;
            }

            if (expectedSeq.HasValue && e.Sequence != expectedSeq.Value)
                return Fail(e.RawRecordRef, $"sequence gap or reorder: expected {expectedSeq}, found {e.Sequence}");

            if (!string.Equals(e.PreviousChainHash, expectedPrev, StringComparison.Ordinal))
                return Fail(e.RawRecordRef, "chain link broken: record was deleted, inserted or reordered");

            if (!string.Equals(e.ChainHash, ComputeHash(e, e.PreviousChainHash ?? string.Empty), StringComparison.Ordinal))
                return Fail(e.RawRecordRef, "chain hash mismatch: record fields were modified");

            chained.Add(e);
            expectedPrev = e.ChainHash!;
            expectedSeq = e.Sequence + 1;
        }

        if (expectedHead is not null)
        {
            var match = chained.FirstOrDefault(x => x.Sequence == expectedHead.Sequence);
            var ok = match is not null
                ? string.Equals(match.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal)
                : anchor is not null && anchor.Sequence == expectedHead.Sequence &&
                  string.Equals(anchor.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal);

            if (!ok)
                return Fail(string.Empty, $"expected head (sequence {expectedHead.Sequence}) not found: archive truncated or rolled back");
        }

        return new ChainVerificationResult(true, chained.Count, legacy, null, null, HeadOf(chained) ?? anchor);
    }

    private static ChainPoint? HeadOf(List<NativeArchiveEntry> chained) =>
        chained.Count == 0 ? null : new ChainPoint(chained[^1].Sequence, chained[^1].ChainHash!);
}