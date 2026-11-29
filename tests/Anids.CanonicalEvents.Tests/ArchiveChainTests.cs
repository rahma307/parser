using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Anids.CanonicalEvents.Layer1;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ArchiveChainTests
{
    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-chain-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp" })
            if (File.Exists(p)) File.Delete(p);
    }

    private static NativeArchiveEntry Add(INativeArchive a, int n, DateTimeOffset? at = null) =>
        a.Append("{\"a\":" + n + "}", "s1", "b1", "zeek", "6.0", "sha256:1", "span-a", archiveTimestampUtc: at);

    private static List<NativeArchiveEntry> Load(string path) =>
        File.ReadAllLines(path).Where(l => !string.IsNullOrWhiteSpace(l))
            .Select(l => JsonSerializer.Deserialize<NativeArchiveEntry>(l)!).ToList();

    private static void Save(string path, IEnumerable<NativeArchiveEntry> entries) =>
        File.WriteAllLines(path, entries.Select(e => JsonSerializer.Serialize(e)));

    private static string Sha(string s) =>
        $"sha256:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant()}";

    [Fact]
    public void IntactChain_Verifies_InMemoryAndFile()
    {
        using var auth = new TestArchiveAuthContext();
        var mem = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        for (var i = 1; i <= 3; i++) Add(mem, i);
        var memResult = mem.VerifyChain();
        Assert.True(memResult.IsValid);
        Assert.Equal(3, memResult.ChainedEntries);
        Assert.Equal(3, mem.GetChainHead()!.Sequence);

        var path = TempPath();
        try
        {
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var e1 = Add(file, 1);
            var e2 = Add(file, 2);
            Assert.Equal(ArchiveChain.Genesis, e1.PreviousChainHash);
            Assert.Equal(e1.ChainHash, e2.PreviousChainHash);
            Assert.True(file.VerifyChain().IsValid);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ModifiedContent_IsDetected_EvenWhenContentHashIsRecomputed()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            for (var i = 1; i <= 3; i++) Add(file, i);
            var entries = Load(path);

            // naive tamper: change the record only
            var naive = entries.ToList();
            naive[1] = naive[1] with { RawJson = """{"a":9}""" };
            Save(path, naive);
            var r1 = file.VerifyChain();
            Assert.False(r1.IsValid);
            Assert.Equal(entries[1].RawRecordRef, r1.BrokenAtRef);

            // smart tamper: change the record AND recompute its content hash
            var smart = entries.ToList();
            smart[1] = smart[1] with { RawJson = """{"a":9}""", RawRecordHash = Sha("""{"a":9}""") };
            Save(path, smart);
            var r2 = file.VerifyChain();
            Assert.False(r2.IsValid);
            Assert.Contains("chain hash mismatch", r2.Error);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void DeletedMiddleRecord_IsDetected()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            for (var i = 1; i <= 4; i++) Add(file, i);
            var entries = Load(path);
            entries.RemoveAt(1);
            Save(path, entries);

            var result = file.VerifyChain();
            Assert.False(result.IsValid);
            Assert.Equal(entries[1].RawRecordRef, result.BrokenAtRef);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReorderedRecords_AreDetected()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            for (var i = 1; i <= 4; i++) Add(file, i);
            var entries = Load(path);
            (entries[1], entries[2]) = (entries[2], entries[1]);
            Save(path, entries);

            Assert.False(file.VerifyChain().IsValid);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void TailTruncation_NeedsAnExternallyStoredHead()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            for (var i = 1; i <= 3; i++) Add(file, i);
            var storedHead = file.GetChainHead();

            var entries = Load(path);
            entries.RemoveAt(entries.Count - 1);
            Save(path, entries);

            Assert.True(file.VerifyChain().IsValid);                   // known limitation without an external head
            Assert.False(file.VerifyChain(expectedHead: storedHead).IsValid); // detected with it
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void Purge_KeepsChainVerifiable_AcrossReopen_AndDetectsAnchorRemoval()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            var old = DateTimeOffset.UtcNow.AddDays(-5);
            Add(file, 1, old);
            Add(file, 2, old);
            Add(file, 3);
            Add(file, 4);

            Assert.Equal(2, file.PurgeExpired(DateTimeOffset.UtcNow));
            var afterPurge = file.VerifyChain();
            Assert.True(afterPurge.IsValid);
            Assert.Equal(2, afterPurge.ChainedEntries);

            Add(file, 5);
            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            var e6 = Add(reopened, 6);
            Assert.Equal(6, e6.Sequence);
            Assert.True(reopened.VerifyChain().IsValid);

            File.Delete(path + ".anchor");   // attacker removes the anchor to hide the purge
            Assert.False(reopened.VerifyChain().IsValid);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void LegacyUnchainedLines_AreStillReadable_AndChainStartsAfterThem()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var legacy = Add(auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin), 1) with { Sequence = 0, PreviousChainHash = null, ChainHash = null };
            Save(path, [legacy]);

            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var first = Add(file, 2);
            Add(file, 3);

            Assert.Equal(ArchiveChain.Genesis, first.PreviousChainHash);
            var result = file.VerifyChain();
            Assert.True(result.IsValid);
            Assert.Equal(1, result.LegacyEntries);
            Assert.Equal(2, result.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void FailedAppend_DoesNotAdvanceSequence_AndSubsequentAppendPreservesValidChain()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var e1 = Add(file, 1);
            Assert.Equal(1, e1.Sequence);
            Assert.Equal(new ChainPoint(1, e1.ChainHash!), file.GetChainHead());

            using (var exclusiveLock = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.Throws<IOException>(() => Add(file, 2));
                Assert.Equal(new ChainPoint(1, e1.ChainHash!), file.GetChainHead());
            }

            var beforeRetry = file.VerifyChain();
            Assert.True(beforeRetry.IsValid);
            Assert.Equal(1, beforeRetry.ChainedEntries);
            Assert.Equal(new ChainPoint(1, e1.ChainHash!), beforeRetry.Head);

            var e2 = Add(file, 2);
            Assert.Equal(2, e2.Sequence);
            Assert.EndsWith("record-000002", e2.RawRecordRef);
            Assert.Equal(e1.ChainHash, e2.PreviousChainHash);
            Assert.Equal(new ChainPoint(2, e2.ChainHash!), file.GetChainHead());

            var afterRetry = file.VerifyChain();
            Assert.True(afterRetry.IsValid);
            Assert.Equal(2, afterRetry.ChainedEntries);
            Assert.Equal(new ChainPoint(2, e2.ChainHash!), afterRetry.Head);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void FailedAppend_FollowedByReopen_ContinuesWithSequentialIds()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);

            using (var exclusiveLock = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.Throws<IOException>(() => Add(file, 2));
            }

            var e2 = Add(file, 2);
            Assert.Equal(2, e2.Sequence);

            var resultBeforeReopen = file.VerifyChain();
            Assert.True(resultBeforeReopen.IsValid);
            Assert.Equal(2, resultBeforeReopen.ChainedEntries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var e3 = Add(reopened, 3);
            Assert.Equal(3, e3.Sequence);
            Assert.EndsWith("record-000003", e3.RawRecordRef);

            var result = reopened.VerifyChain();
            Assert.True(result.IsValid);
            Assert.Equal(3, result.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ArchiveChain_Verify_RejectsIncorrectFirstChainedSequence()
    {
        using var auth = new TestArchiveAuthContext();
        var baseEntry = Add(auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin), 1);

        // 1. No anchor, no legacy prefix, first chained Sequence = 5 -> must fail.
        var badStart = ArchiveChain.Seal(baseEntry with { Sequence = 0, PreviousChainHash = null, ChainHash = null }, 5, ArchiveChain.Genesis);
        var r1 = ArchiveChain.Verify([badStart]);
        Assert.False(r1.IsValid);

        // 2. Legacy prefix of 1 entry (record-000001), followed by chained Sequence = 2 -> must pass.
        var legacy = baseEntry with { Sequence = 0, PreviousChainHash = null, ChainHash = null };
        var validAfterLegacy = ArchiveChain.Seal(baseEntry with { RawRecordRef = "archive://s1/2026/11/24/record-000002", Sequence = 0, PreviousChainHash = null, ChainHash = null }, 2, ArchiveChain.Genesis);
        var r2 = ArchiveChain.Verify([legacy, validAfterLegacy]);
        Assert.True(r2.IsValid);
        Assert.Equal(1, r2.LegacyEntries);
        Assert.Equal(1, r2.ChainedEntries);

        // 3. Anchor at Sequence = 5, followed by chained Sequence = 7 -> must fail.
        var anchor = new ChainPoint(5, "sha256:anchor5");
        var badAfterAnchor = ArchiveChain.Seal(baseEntry with { Sequence = 0, PreviousChainHash = null, ChainHash = null }, 7, anchor.ChainHash);
        var r3 = ArchiveChain.Verify([badAfterAnchor], anchor: anchor);
        Assert.False(r3.IsValid);
    }
}