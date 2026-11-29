using System.Text;
using System.Text.Json;
using Anids.CanonicalEvents.Layer1;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ArchiveScalabilityAndPurgeRecoveryTests
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-m6-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp", path + ".purge-journal" })
            if (File.Exists(p)) File.Delete(p);
    }

    private static NativeArchiveEntry Add(INativeArchive a, int n, DateTimeOffset? at = null) =>
        a.Append("{\"n\":" + n + "}", "s1", "b1", "zeek", "6.0", "sha256:1", "span-a", archiveTimestampUtc: at);

    [Fact]
    public void GetByRef_UsesIndex_AcrossAppendReopenAndPurge()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);

            var old = DateTimeOffset.UtcNow.AddDays(-5);
            var entries = new List<NativeArchiveEntry>();
            for (var i = 1; i <= 10; i++)
                entries.Add(Add(file, i, old));
            for (var i = 11; i <= 20; i++)
                entries.Add(Add(file, i));

            Assert.Equal(entries[0].RawRecordHash, file.GetByRef(entries[0].RawRecordRef)!.RawRecordHash);
            Assert.Equal(entries[9].RawRecordHash, file.GetByRef(entries[9].RawRecordRef)!.RawRecordHash);
            Assert.Equal(entries[19].RawRecordHash, file.GetByRef(entries[19].RawRecordRef)!.RawRecordHash);
            Assert.Null(file.GetByRef("archive://s1/2026/01/01/record-999999"));

            // Reopen and verify index was rebuilt during RecoverState.
            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            Assert.Equal(entries[0].RawRecordHash, reopened.GetByRef(entries[0].RawRecordRef)!.RawRecordHash);
            Assert.Equal(entries[15].RawRecordHash, reopened.GetByRef(entries[15].RawRecordRef)!.RawRecordHash);

            // Purge expired prefix and verify index removes purged refs and keeps remaining refs at updated offsets.
            Assert.Equal(10, reopened.PurgeExpired(DateTimeOffset.UtcNow));
            Assert.Null(reopened.GetByRef(entries[0].RawRecordRef));
            Assert.Null(reopened.GetByRef(entries[9].RawRecordRef));
            Assert.Equal(entries[10].RawRecordHash, reopened.GetByRef(entries[10].RawRecordRef)!.RawRecordHash);
            Assert.Equal(entries[19].RawRecordHash, reopened.GetByRef(entries[19].RawRecordRef)!.RawRecordHash);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void StreamAll_StreamsEntriesLazily_AndEnforcesReplayAuthorization()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var store = TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator);
            var admin = auth.OpenSession(store, ArchiveRole.Admin);
            var ingestor = auth.OpenSession(store, ArchiveRole.Ingestor);
            var analyst = auth.OpenSession(store, ArchiveRole.Analyst);

            for (var i = 1; i <= 5; i++)
                Add(admin, i);

            // Authorization check must fail immediately (not deferred until enumeration).
            Assert.Throws<UnauthorizedAccessException>(() => ingestor.StreamAll());

            // Snapshot boundary: appending while enumerating must not leak into the snapshot.
            var streamed = new List<NativeArchiveEntry>();
            foreach (var entry in analyst.StreamAll())
            {
                if (streamed.Count == 1)
                    Add(admin, 6);
                streamed.Add(entry);
            }

            Assert.Equal(5, streamed.Count);
            Assert.Equal([1L, 2L, 3L, 4L, 5L], streamed.Select(e => e.Sequence).ToArray());

            // In-memory store also streams cleanly.
            var memStore = TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator);
            var memAdmin = auth.OpenSession(memStore, ArchiveRole.Admin);
            Add(memAdmin, 1);
            Add(memAdmin, 2);
            Assert.Equal([1L, 2L], memAdmin.StreamAll().Select(e => e.Sequence).ToArray());
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void PurgeExpired_RecoversAnchorFromJournal_WhenCrashOccursBetweenDataAndAnchorMove()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            var old = DateTimeOffset.UtcNow.AddDays(-5);

            var e1 = Add(file, 1, old);
            var e2 = Add(file, 2, old);
            var e3 = Add(file, 3);
            var e4 = Add(file, 4);

            // Simulate crash right after data file swap, BEFORE .anchor was moved into place.
            File.WriteAllLines(path, [JsonSerializer.Serialize(e3), JsonSerializer.Serialize(e4)], Utf8NoBom);
            if (File.Exists(path + ".anchor"))
                File.Delete(path + ".anchor");
            var journalJson = JsonSerializer.Serialize(new { NewAnchor = new ChainPoint(e2.Sequence, e2.ChainHash!) });
            File.WriteAllText(path + ".purge-journal", journalJson, Utf8NoBom);

            // Reopen must complete the interrupted purge commit by installing the anchor and cleaning up the journal.
            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            Assert.False(File.Exists(path + ".purge-journal"));
            Assert.True(File.Exists(path + ".anchor"));

            var verify = reopened.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(2, verify.ChainedEntries);
            Assert.Equal(new ChainPoint(4, e4.ChainHash!), verify.Head);

            var e5 = Add(reopened, 5);
            Assert.Equal(5, e5.Sequence);
            Assert.True(reopened.VerifyChain().IsValid);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void PurgeExpired_RollsBackJournal_WhenCrashOccursBeforeDataMove()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            var old = DateTimeOffset.UtcNow.AddDays(-5);

            Add(file, 1, old);
            var e2 = Add(file, 2, old);
            Add(file, 3);
            Add(file, 4);

            // Simulate crash BEFORE data file swap: all 4 entries are still in data file, journal + tmp files left behind.
            var journalJson = JsonSerializer.Serialize(new { NewAnchor = new ChainPoint(e2.Sequence, e2.ChainHash!) });
            File.WriteAllText(path + ".purge-journal", journalJson, Utf8NoBom);
            File.WriteAllText(path + ".tmp", "partial", Utf8NoBom);
            File.WriteAllText(path + ".anchor.tmp", "partial", Utf8NoBom);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            Assert.False(File.Exists(path + ".purge-journal"));
            Assert.False(File.Exists(path + ".tmp"));
            Assert.False(File.Exists(path + ".anchor.tmp"));
            Assert.False(File.Exists(path + ".anchor"));

            var verify = reopened.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(4, verify.ChainedEntries);
        }
        finally { Cleanup(path); }
    }
}
