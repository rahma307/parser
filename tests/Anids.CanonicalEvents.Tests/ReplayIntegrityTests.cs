using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ReplayIntegrityTests
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-h6-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp" })
            if (File.Exists(p)) File.Delete(p);
    }

    private static NativeArchiveEntry AppendStats(INativeArchive archive, int secondOffset, int drops = 0, DateTimeOffset? archivedAt = null)
    {
        var ts = $"2026-11-24T00:00:{secondOffset:D2}Z";
        var json = $$"""{"event_type":"stats","timestamp":"{{ts}}","packets_dropped":{{drops}}}""";
        return archive.Append(json, "s1", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: archivedAt);
    }

    private static List<NativeArchiveEntry> Load(string path) =>
        File.ReadAllLines(path, Encoding.UTF8)
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .Select(l => JsonSerializer.Deserialize<NativeArchiveEntry>(l)!)
            .ToList();

    private static void Save(string path, IEnumerable<NativeArchiveEntry> entries) =>
        File.WriteAllLines(path, entries.Select(e => JsonSerializer.Serialize(e)), Utf8NoBom);

    private static string Sha256(string s) =>
        $"sha256:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant()}";

    private static List<NativeArchiveEntry> GetInMemoryOrderedLog(InMemoryNativeArchive archive)
    {
        var engine = typeof(InMemoryNativeArchive)
            .GetField("_engine", BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(archive)!;
        return (List<NativeArchiveEntry>)engine.GetType()
            .GetField("_orderedLog", BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(engine)!;
    }

    [Fact]
    public void ArchiveChain_VerifyForReplay_RejectsIncorrectFirstChainedSequence()
    {
        using var auth = new TestArchiveAuthContext();
        var baseEntry = AppendStats(auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin), 1);

        // 1. No anchor, no legacy prefix, first chained Sequence = 5 -> fail.
        var badStart = ArchiveChain.Seal(baseEntry with { Sequence = 0, PreviousChainHash = null, ChainHash = null }, 5, ArchiveChain.Genesis);
        var r1 = ArchiveChain.VerifyForReplay([badStart]);
        Assert.False(r1.ChainResult.IsValid);

        // 2. Legacy prefix of 1 entry (record-000001), first chained Sequence = 2 -> pass.
        var legacy = baseEntry with { Sequence = 0, PreviousChainHash = null, ChainHash = null };
        var validAfterLegacy = ArchiveChain.Seal(
            baseEntry with { RawRecordRef = "archive://s1/2026/11/24/record-000002", Sequence = 0, PreviousChainHash = null, ChainHash = null },
            2,
            ArchiveChain.Genesis);
        var r2 = ArchiveChain.VerifyForReplay([legacy, validAfterLegacy]);
        Assert.True(r2.ChainResult.IsValid);
        Assert.Empty(r2.CorruptedContentIndices);

        // 3. Anchor at Sequence = 5, first chained Sequence = 7 -> fail.
        var anchor = new ChainPoint(5, "sha256:anchor5");
        var badAfterAnchor = ArchiveChain.Seal(baseEntry with { Sequence = 0, PreviousChainHash = null, ChainHash = null }, 7, anchor.ChainHash);
        var r3 = ArchiveChain.VerifyForReplay([badAfterAnchor], anchor: anchor);
        Assert.False(r3.ChainResult.IsValid);
    }

    [Fact]
    public void ArchiveChain_RejectsLegacyEntriesWhenAnchored_AndAcceptsValidAnchoredSequence()
    {
        using var auth = new TestArchiveAuthContext();
        var baseEntry = AppendStats(auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin), 1);
        var anchor = new ChainPoint(5, "sha256:anchor5");
        var legacy = baseEntry with { RawRecordRef = "archive://s1/2026/11/24/record-000005", Sequence = 0, PreviousChainHash = null, ChainHash = null };
        var chainedAfterAnchor = ArchiveChain.Seal(
            baseEntry with { RawRecordRef = "archive://s1/2026/11/24/record-000006", Sequence = 0, PreviousChainHash = null, ChainHash = null },
            6,
            anchor.ChainHash);

        // 1. Anchor + legacy entry only -> must fail (even when expectedHead equals anchor).
        Assert.False(ArchiveChain.Verify([legacy], anchor: anchor).IsValid);
        Assert.False(ArchiveChain.VerifyForReplay([legacy], anchor: anchor).ChainResult.IsValid);
        Assert.False(ArchiveChain.VerifyForReplay([legacy], anchor: anchor, expectedHead: anchor).ChainResult.IsValid);

        // 2. Anchor + legacy prefix followed by chained entry sealed to anchor -> must fail.
        Assert.False(ArchiveChain.Verify([legacy, chainedAfterAnchor], anchor: anchor).IsValid);
        Assert.False(ArchiveChain.VerifyForReplay([legacy, chainedAfterAnchor], anchor: anchor).ChainResult.IsValid);

        // 3. Anchor followed directly by valid chained entry at anchor.Sequence + 1 -> must pass.
        var verifyOk = ArchiveChain.Verify([chainedAfterAnchor], anchor: anchor);
        Assert.True(verifyOk.IsValid);
        Assert.Equal(1, verifyOk.ChainedEntries);
        Assert.Equal(0, verifyOk.LegacyEntries);

        var replayOk = ArchiveChain.VerifyForReplay([chainedAfterAnchor], anchor: anchor);
        Assert.True(replayOk.ChainResult.IsValid);
        Assert.Equal(1, replayOk.ChainResult.ChainedEntries);
        Assert.Equal(0, replayOk.ChainResult.LegacyEntries);
        Assert.Empty(replayOk.CorruptedContentIndices);
    }

    [Fact]
    public void ArchiveChain_VerifyForReplay_EnforcesExpectedTerminalHead()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var e1 = AppendStats(archive, 1);
        var e2 = AppendStats(archive, 2);
        var e3 = AppendStats(archive, 3);

        var head2 = new ChainPoint(2, e2.ChainHash!);
        var head3 = new ChainPoint(3, e3.ChainHash!);

        // Exact terminal head match -> pass.
        var exact = ArchiveChain.VerifyForReplay([e1, e2, e3], expectedHead: head3);
        Assert.True(exact.ChainResult.IsValid);

        // Truncated archive (stops at 2 when expecting 3) -> fail.
        var truncated = ArchiveChain.VerifyForReplay([e1, e2], expectedHead: head3);
        Assert.False(truncated.ChainResult.IsValid);

        // Unexpected records after expectedHead (archive has 1..3, expected terminal head is 2) -> fail.
        var unexpectedTrailing = ArchiveChain.VerifyForReplay([e1, e2, e3], expectedHead: head2);
        Assert.False(unexpectedTrailing.ChainResult.IsValid);

        // Empty archive with expectedHead -> fail.
        var empty = ArchiveChain.VerifyForReplay([], expectedHead: head3);
        Assert.False(empty.ChainResult.IsValid);

        // Purged archive where anchor itself equals expectedHead -> pass; different anchor -> fail.
        var anchorMatches = ArchiveChain.VerifyForReplay([], anchor: head3, expectedHead: head3);
        Assert.True(anchorMatches.ChainResult.IsValid);
        var anchorMismatch = ArchiveChain.VerifyForReplay([], anchor: head2, expectedHead: head3);
        Assert.False(anchorMismatch.ChainResult.IsValid);
    }

    [Fact]
    public void ReplayArchive_QuarantinesSingleRecordContentMismatch_WhenChainIsIntact()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1, drops: 0);
            AppendStats(archive, 2, drops: 0);
            AppendStats(archive, 3, drops: 0);

            // Naive tamper: modify RawJson of middle record only, leaving RawRecordHash & ChainHash links intact.
            var entries = Load(path);
            entries[1] = entries[1] with { RawJson = """{"event_type":"stats","timestamp":"2026-11-24T00:00:02Z","packets_dropped":99}""" };
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(reopened, store, [new SensorHealthAdapter()]);

            var replayed = pipeline.ReplayArchive();

            Assert.Equal(2, replayed.Count);
            Assert.Equal(2, store.GetAll().Count);
            var quarantined = Assert.Single(pipeline.Quarantine);
            Assert.Equal("ArchiveIntegrityException", quarantined.ErrorType);
            Assert.Equal(entries[1].RawRecordRef, quarantined.RawRecordRef);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReplayArchive_ThrowsBeforeAnyIngestion_WhenChainHashIsTampered()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1);
            AppendStats(archive, 2);
            AppendStats(archive, 3);

            var entries = Load(path);
            entries[1] = entries[1] with { ChainHash = "sha256:tampered-chain" };
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(reopened, store, [new SensorHealthAdapter()]);

            Assert.Throws<ArchiveIntegrityException>(() => pipeline.ReplayArchive());
            Assert.Empty(store.GetAll());
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReplayArchive_ThrowsBeforeAnyIngestion_WhenMiddleRecordDeleted()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1);
            AppendStats(archive, 2);
            AppendStats(archive, 3);

            var entries = Load(path);
            entries.RemoveAt(1);
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(reopened, store, [new SensorHealthAdapter()]);

            Assert.Throws<ArchiveIntegrityException>(() => pipeline.ReplayArchive());
            Assert.Empty(store.GetAll());
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReplayArchive_ThrowsBeforeAnyIngestion_WhenRecordsAreReordered()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1);
            AppendStats(archive, 2);
            AppendStats(archive, 3);

            var entries = Load(path);
            (entries[1], entries[2]) = (entries[2], entries[1]);
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(reopened, store, [new SensorHealthAdapter()]);

            Assert.Throws<ArchiveIntegrityException>(() => pipeline.ReplayArchive());
            Assert.Empty(store.GetAll());
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReplayArchive_ThrowsBeforeAnyIngestion_WhenSmartTamperingRecomputesContentHashWithoutChainHash()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1);
            AppendStats(archive, 2);
            AppendStats(archive, 3);

            var entries = Load(path);
            var tamperedJson = """{"event_type":"stats","timestamp":"2026-11-24T00:00:02Z","packets_dropped":55}""";
            entries[1] = entries[1] with { RawJson = tamperedJson, RawRecordHash = Sha256(tamperedJson) };
            Assert.True(entries[1].VerifyIntegrity()); // Content hash matches RawJson, so only chain verification catches it.
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(reopened, store, [new SensorHealthAdapter()]);

            Assert.Throws<ArchiveIntegrityException>(() => pipeline.ReplayArchive());
            Assert.Empty(store.GetAll());
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReplayArchive_ThrowsBeforeAnyIngestion_WhenAnchorFileIsDeletedAfterPurge()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            var old = DateTimeOffset.UtcNow.AddDays(-5);
            AppendStats(archive, 1, archivedAt: old);
            AppendStats(archive, 2, archivedAt: old);
            AppendStats(archive, 3);
            AppendStats(archive, 4);

            Assert.Equal(2, archive.PurgeExpired(DateTimeOffset.UtcNow));
            Assert.True(File.Exists(path + ".anchor"));
            File.Delete(path + ".anchor");

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Analyst);
            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(reopened, store, [new SensorHealthAdapter()]);

            Assert.Throws<ArchiveIntegrityException>(() => pipeline.ReplayArchive());
            Assert.Empty(store.GetAll());
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReplayArchive_ThrowsBeforeAnyIngestion_WhenExpectedHeadDetectsTruncationOrTrailingRecords()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1);
            var e2 = AppendStats(archive, 2);
            var e3 = AppendStats(archive, 3);

            var head2 = new ChainPoint(2, e2.ChainHash!);
            var head3 = new ChainPoint(3, e3.ChainHash!);

            var store1 = new IdempotentEventStore();
            var pipeline1 = new CanonicalNormalizationPipeline(archive, store1, [new SensorHealthAdapter()]);
            // Unexpected record 3 exists after expectedHead=head2 -> fail before ingestion.
            Assert.Throws<ArchiveIntegrityException>(() => pipeline1.ReplayArchive(null, head2));
            Assert.Empty(store1.GetAll());

            // Exact match succeeds.
            var storeOk = new IdempotentEventStore();
            var pipelineOk = new CanonicalNormalizationPipeline(archive, storeOk, [new SensorHealthAdapter()]);
            var okEvents = pipelineOk.ReplayArchive(null, head3);
            Assert.Equal(3, okEvents.Count);

            // Truncate record 3 and verify expectedHead=head3 fails before ingestion.
            var entries = Load(path);
            entries.RemoveAt(2);
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            var store2 = new IdempotentEventStore();
            var pipeline2 = new CanonicalNormalizationPipeline(reopened, store2, [new SensorHealthAdapter()]);
            Assert.Throws<ArchiveIntegrityException>(() => pipeline2.ReplayArchive(null, head3));
            Assert.Empty(store2.GetAll());
        }
        finally { Cleanup(path); }
    }

    [Theory]
    [InlineData("null")]
    [InlineData("{bad-json}")]
    [InlineData("""{"SensorId":null,"RawRecordRef":"r","RawRecordHash":"h","RawJson":"{}"}""")]
    public void ReplayArchive_ThrowsJsonExceptionBeforeAnyIngestion_WhenDiskCorruptedPostOpen(string corruptLine)
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1);
            AppendStats(archive, 2);

            File.AppendAllText(path, corruptLine + Environment.NewLine, Utf8NoBom);

            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(archive, store, [new SensorHealthAdapter()]);

            Assert.Throws<JsonException>(() => pipeline.ReplayArchive());
            Assert.Empty(store.GetAll());
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ReplayAll_ThrowsArchiveIntegrityException_OnTamperedArchiveAndExpectedHeadMismatch()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var archive = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            AppendStats(archive, 1);
            AppendStats(archive, 2);

            var entries = Load(path);
            entries[0] = entries[0] with { RawJson = """{"event_type":"stats","timestamp":"2026-11-24T00:00:01Z","packets_dropped":77}""" };
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            Assert.Throws<ArchiveIntegrityException>(() => reopened.ReplayAll());

            var memStore = TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator);
            var mWriter = auth.OpenSession(memStore, ArchiveRole.Ingestor);
            var mReader = auth.OpenSession(memStore, ArchiveRole.Analyst);
            var m1 = AppendStats(mWriter, 1);
            AppendStats(mWriter, 2);
            var verified = Assert.IsAssignableFrom<IVerifiedNativeArchive>(mReader);
            Assert.Throws<ArchiveIntegrityException>(() => verified.ReplayAll(new ChainPoint(1, m1.ChainHash!)));
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void InMemoryArchive_RejectsContentAndChainTampering_OnReplayAllAndReplayArchive()
    {
        using var auth = new TestArchiveAuthContext();

        // 1. Content tampering in memory: ReplayAll throws; ReplayArchive quarantines tampered entry.
        var memContentStore = TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator);
        var memContent = auth.OpenSession(memContentStore, ArchiveRole.Admin);
        AppendStats(memContent, 1);
        var m2 = AppendStats(memContent, 2);
        AppendStats(memContent, 3);

        var logContent = GetInMemoryOrderedLog(memContentStore);
        logContent[1] = m2 with { RawJson = """{"event_type":"stats","timestamp":"2026-11-24T00:00:02Z","packets_dropped":99}""" };

        Assert.Throws<ArchiveIntegrityException>(() => memContent.ReplayAll());

        var store1 = new IdempotentEventStore();
        var pipeline1 = new CanonicalNormalizationPipeline(memContent, store1, [new SensorHealthAdapter()]);
        var replayed = pipeline1.ReplayArchive();
        Assert.Equal(2, replayed.Count);
        Assert.Equal(2, store1.GetAll().Count);
        var q = Assert.Single(pipeline1.Quarantine);
        Assert.Equal(nameof(ArchiveIntegrityException), q.ErrorType);
        Assert.Equal(m2.RawRecordRef, q.RawRecordRef);

        // 2. Chain tampering in memory: ReplayAll and ReplayArchive both throw before any ingestion.
        var memChainStore = TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator);
        var memChain = auth.OpenSession(memChainStore, ArchiveRole.Admin);
        AppendStats(memChain, 1);
        var c2 = AppendStats(memChain, 2);
        AppendStats(memChain, 3);

        var logChain = GetInMemoryOrderedLog(memChainStore);
        logChain[1] = c2 with { ChainHash = "sha256:tampered-in-memory" };

        Assert.Throws<ArchiveIntegrityException>(() => memChain.ReplayAll());

        var store2 = new IdempotentEventStore();
        var pipeline2 = new CanonicalNormalizationPipeline(memChain, store2, [new SensorHealthAdapter()]);
        Assert.Throws<ArchiveIntegrityException>(() => pipeline2.ReplayArchive());
        Assert.Empty(store2.GetAll());
    }

    [Fact]
    public void ReplayArchive_ThrowsNotSupportedException_WhenArchiveDoesNotSupportVerifiedReplay()
    {
        using var auth = new TestArchiveAuthContext();
        var mem = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var validEntry = AppendStats(mem, 1);
        var unverifiedArchive = new UnverifiedStubArchive([validEntry]);
        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(unverifiedArchive, store, [new SensorHealthAdapter()]);

        Assert.Throws<NotSupportedException>(() => pipeline.ReplayArchive());
        Assert.Empty(store.GetAll());
    }

    [Fact]
    public void ProcessArchiveEntry_RejectsTamperedEntry_AndTryProcessQuarantinesIt()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var entry = AppendStats(archive, 1);
        var tampered = entry with { RawJson = """{"event_type":"stats","timestamp":"2026-11-24T00:00:01Z","packets_dropped":42}""" };

        var store = new IdempotentEventStore();
        var pipeline = new CanonicalNormalizationPipeline(archive, store, [new SensorHealthAdapter()]);

        Assert.Throws<ArchiveIntegrityException>(() => pipeline.ProcessArchiveEntry(tampered));
        Assert.False(pipeline.TryProcessArchiveEntry(tampered, out _));
        var quarantined = Assert.Single(pipeline.Quarantine);
        Assert.Equal("ArchiveIntegrityException", quarantined.ErrorType);
        Assert.Equal(tampered.RawRecordRef, quarantined.RawRecordRef);
        Assert.Empty(store.GetAll());
    }

    [Fact]
    public void ReplayArchive_ProcessesValidLegacyPrefix_AndQuarantinesCorruptLegacyEntry()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var mem = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
            var l1 = AppendStats(mem, 1) with { Sequence = 0, PreviousChainHash = null, ChainHash = null };
            var l2 = AppendStats(mem, 2) with
            {
                Sequence = 0,
                PreviousChainHash = null,
                ChainHash = null,
                RawJson = """{"event_type":"stats","timestamp":"2026-11-24T00:00:02Z","packets_dropped":88}"""
            };
            Save(path, [l1, l2]);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Analyst);
            var store = new IdempotentEventStore();
            var pipeline = new CanonicalNormalizationPipeline(reopened, store, [new SensorHealthAdapter()]);

            var events = pipeline.ReplayArchive();

            Assert.Single(events);
            Assert.Single(store.GetAll());
            var q = Assert.Single(pipeline.Quarantine);
            Assert.Equal("ArchiveIntegrityException", q.ErrorType);
            Assert.Equal(l2.RawRecordRef, q.RawRecordRef);
        }
        finally { Cleanup(path); }
    }

    private sealed class UnverifiedStubArchive(IReadOnlyList<NativeArchiveEntry> entries) : INativeArchive
    {
        public NativeArchiveEntry Append(string rawJson, string sensorId, string sensorEpoch, string sensorProduct, string sensorVersion, string sensorConfigHash, string observationPoint, string? nativeRecordId = null, DateTimeOffset? archiveTimestampUtc = null) =>
            throw new NotSupportedException();

        public NativeArchiveEntry? GetByRef(string rawRecordRef) => null;

        public IReadOnlyList<NativeArchiveEntry> ReplayAll() => entries;

        public int PurgeExpired(DateTimeOffset nowUtc) => 0;

        public ChainPoint? GetChainHead() => null;

        public ChainVerificationResult VerifyChain(ChainPoint? expectedHead = null) =>
            new(true, 0, entries.Count, null, null, null);
    }
}
