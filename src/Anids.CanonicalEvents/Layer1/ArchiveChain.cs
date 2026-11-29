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
/// Verification outcome for replay preflight: chain/sequence defects invalidate <see cref="ChainResult"/>,
/// while single-record content hash mismatches are isolated in <see cref="CorruptedContentIndices"/>.
/// </summary>
public sealed record ReplayVerificationResult(
    ChainVerificationResult ChainResult,
    IReadOnlySet<int> CorruptedContentIndices);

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
        ChainPoint? expectedHead = null) =>
        VerifyCore(
            entries,
            anchor,
            expectedHead,
            stopOnContentMismatch: true,
            requireTerminalExpectedHead: false).ChainResult;

    /// <summary>
    /// Verifies the archive chain, first-sequence invariant, and optional expected terminal head before replay,
    /// isolating single-record content hash mismatches so the pipeline can quarantine them when the chain is intact.
    /// </summary>
    public static ReplayVerificationResult VerifyForReplay(
        IReadOnlyList<NativeArchiveEntry> entries,
        ChainPoint? anchor = null,
        ChainPoint? expectedHead = null) =>
        VerifyCore(
            entries,
            anchor,
            expectedHead,
            stopOnContentMismatch: false,
            requireTerminalExpectedHead: true);

    internal static long ResolveSequenceCeiling(IReadOnlyList<NativeArchiveEntry> entries)
    {
        long maxSeq = 0;
        foreach (var entry in entries)
        {
            if (TryParseRecordSequence(entry.RawRecordRef, out var parsed) && parsed > maxSeq)
                maxSeq = parsed;
        }
        return Math.Max(maxSeq, entries.Count);
    }

    internal static void ThrowIfStrictReplayInvalid(ArchiveReplaySnapshot snapshot)
    {
        var chainResult = snapshot.Verification.ChainResult;
        if (!chainResult.IsValid)
        {
            throw new ArchiveIntegrityException(
                $"Archive chain verification failed: {chainResult.Error}",
                chainResult.BrokenAtRef);
        }

        if (snapshot.Verification.CorruptedContentIndices.Count > 0)
        {
            var firstBadIndex = snapshot.Verification.CorruptedContentIndices.Min();
            var badEntry = snapshot.Entries[firstBadIndex];
            throw new ArchiveIntegrityException(
                $"Record content integrity check failed for '{badEntry.RawRecordRef}'.",
                badEntry.RawRecordRef);
        }
    }

    private static ReplayVerificationResult VerifyCore(
        IReadOnlyList<NativeArchiveEntry> entries,
        ChainPoint? anchor,
        ChainPoint? expectedHead,
        bool stopOnContentMismatch,
        bool requireTerminalExpectedHead)
    {
        var legacy = 0;
        long maxLegacyRefSeq = 0;
        var chained = new List<NativeArchiveEntry>();
        var corruptedContentIndices = new HashSet<int>();
        var expectedPrev = anchor?.ChainHash ?? Genesis;
        long? expectedSeq = anchor is null ? null : anchor.Sequence + 1;

        ReplayVerificationResult Fail(string reference, string error) =>
            new(new ChainVerificationResult(false, chained.Count, legacy, reference, error, HeadOf(chained)), corruptedContentIndices);

        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (!e.VerifyIntegrity())
            {
                if (stopOnContentMismatch)
                    return Fail(e.RawRecordRef, "record content does not match its content hash");

                corruptedContentIndices.Add(i);
            }

            if (!e.IsChained)
            {
                if (anchor is not null || chained.Count > 0)
                {
                    return Fail(
                        e.RawRecordRef,
                        "unchained record found after archive anchor or chained records");
                }

                legacy++;
                if (TryParseRecordSequence(e.RawRecordRef, out var parsed) && parsed > maxLegacyRefSeq)
                    maxLegacyRefSeq = parsed;
                continue;
            }

            // Without an anchor, the first chained sequence must start at 1 or immediately after any legacy prefix.
            expectedSeq ??= Math.Max(maxLegacyRefSeq, legacy) + 1;

            if (e.Sequence != expectedSeq.Value)
                return Fail(e.RawRecordRef, $"sequence gap or reorder: expected {expectedSeq}, found {e.Sequence}");

            if (!string.Equals(e.PreviousChainHash, expectedPrev, StringComparison.Ordinal))
                return Fail(e.RawRecordRef, "chain link broken: record was deleted, inserted or reordered");

            if (!string.Equals(e.ChainHash, ComputeHash(e, e.PreviousChainHash ?? string.Empty), StringComparison.Ordinal))
                return Fail(e.RawRecordRef, "chain hash mismatch: record fields were modified");

            chained.Add(e);
            expectedPrev = e.ChainHash!;
            expectedSeq = e.Sequence + 1;
        }

        var terminalHead = HeadOf(chained) ?? anchor;
        if (expectedHead is not null)
        {
            if (requireTerminalExpectedHead)
            {
                var ok = terminalHead is not null &&
                         terminalHead.Sequence == expectedHead.Sequence &&
                         string.Equals(terminalHead.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal);

                if (!ok)
                {
                    var brokenAt = chained.Count > 0 ? chained[^1].RawRecordRef : string.Empty;
                    return Fail(brokenAt, $"expected terminal head (sequence {expectedHead.Sequence}) does not match archive terminal head");
                }
            }
            else
            {
                var match = chained.FirstOrDefault(x => x.Sequence == expectedHead.Sequence);
                var ok = match is not null
                    ? string.Equals(match.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal)
                    : anchor is not null && anchor.Sequence == expectedHead.Sequence &&
                      string.Equals(anchor.ChainHash, expectedHead.ChainHash, StringComparison.Ordinal);

                if (!ok)
                    return Fail(string.Empty, $"expected head (sequence {expectedHead.Sequence}) not found: archive truncated or rolled back");
            }
        }

        return new ReplayVerificationResult(
            new ChainVerificationResult(true, chained.Count, legacy, null, null, terminalHead),
            corruptedContentIndices);
    }

    internal static string FormatRawRecordRef(string sensorId, DateTimeOffset archivedAtUtc, long sequence)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sensorId);
        var escapedSensorId = Uri.EscapeDataString(sensorId);
        var utc = archivedAtUtc.ToUniversalTime();
        return string.Create(
            CultureInfo.InvariantCulture,
            $"archive://{escapedSensorId}/{utc:yyyy/MM/dd}/record-{sequence:D6}");
    }

    private static bool TryParseRecordSequence(string rawRecordRef, out long sequence)
    {
        var idx = rawRecordRef.LastIndexOf("record-", StringComparison.Ordinal);
        if (idx >= 0 && long.TryParse(
                rawRecordRef[(idx + "record-".Length)..],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out sequence))
        {
            return true;
        }

        sequence = 0;
        return false;
    }

    private static ChainPoint? HeadOf(List<NativeArchiveEntry> chained) =>
        chained.Count == 0 ? null : new ChainPoint(chained[^1].Sequence, chained[^1].ChainHash!);
}