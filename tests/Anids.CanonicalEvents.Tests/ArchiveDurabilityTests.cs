using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Anids.CanonicalEvents.Layer1;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ArchiveDurabilityTests
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-h4-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp" })
            if (File.Exists(p)) File.Delete(p);
    }

    private static NativeArchiveEntry Add(INativeArchive a, int n, DateTimeOffset? at = null) =>
        a.Append("{\"a\":" + n + "}", "s1", "b1", "zeek", "6.0", "sha256:1", "span-a", archiveTimestampUtc: at);

    private static List<NativeArchiveEntry> Load(string path) =>
        File.ReadAllLines(path, Encoding.UTF8)
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .Select(l => JsonSerializer.Deserialize<NativeArchiveEntry>(l)!)
            .ToList();

    private static void Save(string path, IEnumerable<NativeArchiveEntry> entries) =>
        File.WriteAllLines(path, entries.Select(e => JsonSerializer.Serialize(e)), Utf8NoBom);

    [Fact]
    public void RecoverState_TruncatesTornFinalLine_AndPreservesPrecedingEntries()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            var e2 = Add(file, 2);
            var validLength = new FileInfo(path).Length;

            File.AppendAllText(path, """{"RawRecordRef":"archive://s1/2026/11/24/record-000003","Sequence":""", Utf8NoBom);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);

            Assert.Equal(2, reopened.ReplayAll().Count);
            Assert.Equal(new ChainPoint(2, e2.ChainHash!), reopened.GetChainHead());
            var verify = reopened.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(2, verify.ChainedEntries);
            Assert.Equal(validLength, new FileInfo(path).Length);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RecoverState_WhenOnlyLineIsTorn_TruncatesFileToZero()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            File.WriteAllText(path, """{"RawRecordRef":"archive://s1/2026/11/24/record-000001","Sequence":""", Utf8NoBom);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);

            Assert.Empty(reopened.ReplayAll());
            Assert.Null(reopened.GetChainHead());
            Assert.Equal(0, new FileInfo(path).Length);

            var first = Add(reopened, 1);
            Assert.Equal(1, first.Sequence);
            Assert.Equal(ArchiveChain.Genesis, first.PreviousChainHash);

            var verify = reopened.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(1, verify.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RecoverState_ThrowsJsonException_WhenMiddleLineIsCorrupt()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            Add(file, 2);
            Add(file, 3);

            var lines = File.ReadAllLines(path, Encoding.UTF8);
            lines[1] = """{"RawRecordRef":"broken","Sequence":""";
            File.WriteAllLines(path, lines, Utf8NoBom);

            Assert.Throws<JsonException>(() => TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator));
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RecoverState_ThrowsJsonException_WhenFinalLineIsInvalidJsonWithNewline()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            File.AppendAllText(path, "{bad-json}" + Environment.NewLine, Utf8NoBom);

            Assert.Throws<JsonException>(() => TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator));
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RecoverState_ThrowsJsonException_WhenFinalLineIsCompleteJsonButInvalidEntry()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            File.AppendAllText(path, """{"Sequence":"not-a-number"}""", Utf8NoBom);

            Assert.Throws<JsonException>(() => TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator));
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void VerifyChain_PreservesAndDetectsTamperedCompleteFinalLine()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            Add(file, 2);

            var entries = Load(path);
            entries[1] = entries[1] with { ChainHash = "sha256:tampered" };
            Save(path, entries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Assert.Equal(2, Load(path).Count);
            Assert.Equal(2, reopened.ReplayVerifiedSnapshot().Entries.Count);
            Assert.Throws<ArchiveIntegrityException>(() => reopened.ReplayAll());

            var verify = reopened.VerifyChain();
            Assert.False(verify.IsValid);
            Assert.Equal(entries[1].RawRecordRef, verify.BrokenAtRef);
            Assert.Contains("chain hash mismatch", verify.Error);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void Append_AfterTornLineRecovery_AndReopen_ContinuesSequenceAndChain()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            var e2 = Add(file, 2);

            File.AppendAllText(path, "{\"RawRecordRef\":\"archive://s1/2026/11/24/record-000003\",\"RawJson\":\"{\\\"", Utf8NoBom);

            var recovered = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var e3 = Add(recovered, 3);
            Assert.Equal(3, e3.Sequence);
            Assert.EndsWith("record-000003", e3.RawRecordRef);
            Assert.Equal(e2.ChainHash, e3.PreviousChainHash);

            var v1 = recovered.VerifyChain();
            Assert.True(v1.IsValid);
            Assert.Equal(3, v1.ChainedEntries);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var e4 = Add(reopened, 4);
            Assert.Equal(4, e4.Sequence);
            Assert.Equal(e3.ChainHash, e4.PreviousChainHash);

            var v2 = reopened.VerifyChain();
            Assert.True(v2.IsValid);
            Assert.Equal(4, v2.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void PurgeExpired_WorksAfterAppends_AndReopen()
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

            var e5 = Add(file, 5);
            Assert.Equal(5, e5.Sequence);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention), ArchiveRole.Admin);
            var e6 = Add(reopened, 6);
            Assert.Equal(6, e6.Sequence);

            var finalVerify = reopened.VerifyChain();
            Assert.True(finalVerify.IsValid);
            Assert.Equal(4, finalVerify.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RecoverState_CompleteFinalRecordWithoutNewline_AllowsSubsequentAppend()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            var e2 = Add(file, 2);

            var lines = File.ReadAllLines(path, Encoding.UTF8).Where(l => !string.IsNullOrWhiteSpace(l)).ToArray();
            File.WriteAllText(path, string.Join("\n", lines), Utf8NoBom); // No trailing newline after record 2

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Assert.Equal(2, reopened.ReplayAll().Count);
            Assert.Equal(new ChainPoint(2, e2.ChainHash!), reopened.GetChainHead());

            var e3 = Add(reopened, 3);
            Assert.Equal(3, e3.Sequence);
            Assert.Equal(e2.ChainHash, e3.PreviousChainHash);

            var rawLines = File.ReadAllLines(path, Encoding.UTF8);
            Assert.Equal(3, rawLines.Length);
            Assert.All(rawLines, l => Assert.False(string.IsNullOrWhiteSpace(l)));

            var reopenedAfterAppend = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var verify = reopenedAfterAppend.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(3, verify.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RecoverState_ThrowsJsonException_WhenFinalLineIsMalformedJsonWithoutNewline()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Add(file, 1);
            File.AppendAllText(path, "{bad-json}", Utf8NoBom); // Invalid syntax without newline

            Assert.Throws<JsonException>(() => TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator));
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void Append_CallsFlushToDiskTrue_AndHoldsFileShareReadDuringWrite()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var flushCalls = new List<bool>();
            var readerAllowedDuringWrite = false;
            IOException? concurrentWriterError = null;

            var file = auth.OpenSession(new AppendOnlyFileNativeArchive(
                path,
                auth.Authenticator,
                retentionPolicy: null,
                writeStreamFactory: p => new SpyFileStream(
                    p,
                    onFlush: flushToDisk =>
                    {
                        flushCalls.Add(flushToDisk);

                        // While the write stream holds FileShare.Read, a compatible reader can read,
                        // whereas another writer is blocked with IOException.
                        using (var reader = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                        {
                            readerAllowedDuringWrite = reader.CanRead;
                        }

                        try
                        {
                            using var rivalWriter = new FileStream(p, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
                        }
                        catch (IOException ex)
                        {
                            concurrentWriterError = ex;
                        }
                    })), ArchiveRole.Admin);

            var e1 = Add(file, 1);
            Assert.Equal(1, e1.Sequence);
            Assert.Single(flushCalls);
            Assert.True(flushCalls[0]);
            Assert.True(readerAllowedDuringWrite);
            // On Windows, FileShare.Read enforces mandatory OS-level single-writer exclusion.
            // On Linux/Unix, .NET maps FileShare.Read to POSIX advisory flock(LOCK_SH), which does not block a second writer.
            if (OperatingSystem.IsWindows())
            {
                Assert.NotNull(concurrentWriterError);
            }
            Assert.True(file.VerifyChain().IsValid);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void Append_WhenPartialWriteFails_RollsBackTruncatedBytes_AndAllowsSubsequentAppend()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var shouldFailNextWrite = false;
            var file = auth.OpenSession(new AppendOnlyFileNativeArchive(
                path,
                auth.Authenticator,
                retentionPolicy: null,
                writeStreamFactory: p => new SpyFileStream(
                    p,
                    onWrite: (stream, buffer, offset, count) =>
                    {
                        if (shouldFailNextWrite)
                        {
                            var partial = Math.Min(12, count);
                            stream.BaseWrite(buffer, offset, partial);
                            throw new IOException("Simulated mid-write disk failure");
                        }

                        stream.BaseWrite(buffer, offset, count);
                    })), ArchiveRole.Admin);

            var e1 = Add(file, 1);
            var lenAfterE1 = new FileInfo(path).Length;

            shouldFailNextWrite = true;
            Assert.Throws<IOException>(() => Add(file, 2));

            // File must have been rolled back to pre-write length and chain head untouched.
            Assert.Equal(lenAfterE1, new FileInfo(path).Length);
            Assert.Equal(new ChainPoint(1, e1.ChainHash!), file.GetChainHead());

            shouldFailNextWrite = false;
            var e2 = Add(file, 2);
            Assert.Equal(2, e2.Sequence);
            Assert.Equal(e1.ChainHash, e2.PreviousChainHash);

            var verify = file.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(2, verify.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void Append_WhenPartialWriteAndRollbackBothFail_BlocksFurtherAppendsUntilReopen()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var failWriteAndRollback = false;
            var file = auth.OpenSession(new AppendOnlyFileNativeArchive(
                path,
                auth.Authenticator,
                retentionPolicy: null,
                writeStreamFactory: p => new SpyFileStream(
                    p,
                    onWrite: (stream, buffer, offset, count) =>
                    {
                        if (failWriteAndRollback)
                        {
                            var partial = Math.Min(12, count);
                            stream.BaseWrite(buffer, offset, partial);
                            throw new IOException("Simulated partial write failure");
                        }

                        stream.BaseWrite(buffer, offset, count);
                    },
                    onSetLength: (stream, length) =>
                    {
                        if (failWriteAndRollback)
                            throw new IOException("Simulated rollback SetLength failure");

                        stream.BaseSetLength(length);
                    })), ArchiveRole.Admin);

            var e1 = Add(file, 1);
            failWriteAndRollback = true;
            Assert.Throws<IOException>(() => Add(file, 2));

            // Instance must refuse further writes until reopened/recovered.
            failWriteAndRollback = false;
            Assert.Throws<InvalidOperationException>(() => Add(file, 2));
            Assert.Equal(new ChainPoint(1, e1.ChainHash!), file.GetChainHead());

            // Reopening recovers the torn tail and restores append capability.
            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Assert.Single(reopened.ReplayAll());
            var e2 = Add(reopened, 2);
            Assert.Equal(2, e2.Sequence);
            Assert.Equal(e1.ChainHash, e2.PreviousChainHash);

            var verify = reopened.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(2, verify.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void Append_WhenDisposeFailsAfterSuccessfulFlush_BlocksFurtherAppendsUntilReopen()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var failDispose = true;
            var file = auth.OpenSession(new AppendOnlyFileNativeArchive(
                path,
                auth.Authenticator,
                retentionPolicy: null,
                writeStreamFactory: p => new SpyFileStream(
                    p,
                    onDispose: () =>
                    {
                        if (failDispose)
                            throw new IOException("Simulated stream close failure after flush");
                    })), ArchiveRole.Admin);

            Assert.Throws<IOException>(() => Add(file, 1));
            Assert.True(new FileInfo(path).Length > 0);
            Assert.Null(file.GetChainHead());

            // Same instance must refuse further appends instead of reusing sequence 1.
            failDispose = false;
            Assert.Throws<InvalidOperationException>(() => Add(file, 2));

            // Reopening recovers the persisted first record and continues with sequence 2.
            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var existing = Assert.Single(reopened.ReplayAll());
            Assert.Equal(1, existing.Sequence);

            var e2 = Add(reopened, 2);
            Assert.Equal(2, e2.Sequence);
            Assert.Equal(existing.ChainHash, e2.PreviousChainHash);

            var verify = reopened.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(2, verify.ChainedEntries);
        }
        finally { Cleanup(path); }
    }

    [Theory]
    [InlineData("RawRecordRef")]
    [InlineData("RawRecordHash")]
    [InlineData("SensorId")]
    [InlineData("SensorEpoch")]
    [InlineData("SensorProduct")]
    [InlineData("SensorVersion")]
    [InlineData("SensorConfigHash")]
    [InlineData("ObservationPoint")]
    [InlineData("ArchivedAtUtc")]
    [InlineData("RawJson")]
    public void RecoverState_ThrowsJsonException_WhenAnyRequiredFieldIsMissing(string missingField)
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var seed = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var entry = Add(seed, 1);

            var obj = JsonNode.Parse(JsonSerializer.Serialize(entry))!.AsObject();
            obj.Remove(missingField);
            File.WriteAllText(path, obj.ToJsonString() + Environment.NewLine, Utf8NoBom);

            Assert.Throws<JsonException>(() => TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator));
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RecoverState_AllowsMissingOptionalFields_ForLegacyEntries()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var seed = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var entry = Add(seed, 1);

            var obj = JsonNode.Parse(JsonSerializer.Serialize(entry))!.AsObject();
            obj.Remove("NativeRecordId");
            obj.Remove("Sequence");
            obj.Remove("PreviousChainHash");
            obj.Remove("ChainHash");
            File.WriteAllText(path, obj.ToJsonString() + Environment.NewLine, Utf8NoBom);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            var loaded = Assert.Single(reopened.ReplayAll());
            Assert.Null(loaded.NativeRecordId);
            Assert.Equal(0, loaded.Sequence);
            Assert.Null(loaded.PreviousChainHash);
            Assert.Null(loaded.ChainHash);

            var verify = reopened.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(1, verify.LegacyEntries);
        }
        finally { Cleanup(path); }
    }

    private sealed class SpyFileStream : FileStream
    {
        private readonly Action<bool>? _onFlush;
        private readonly Action<SpyFileStream, byte[], int, int>? _onWrite;
        private readonly Action<SpyFileStream, long>? _onSetLength;
        private readonly Action? _onDispose;

        public SpyFileStream(
            string path,
            Action<bool>? onFlush = null,
            Action<SpyFileStream, byte[], int, int>? onWrite = null,
            Action<SpyFileStream, long>? onSetLength = null,
            Action? onDispose = null)
            : base(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read)
        {
            _onFlush = onFlush;
            _onWrite = onWrite;
            _onSetLength = onSetLength;
            _onDispose = onDispose;
        }

        public void BaseWrite(byte[] buffer, int offset, int count) => base.Write(buffer, offset, count);

        public void BaseSetLength(long value) => base.SetLength(value);

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (_onWrite is not null)
                _onWrite(this, buffer, offset, count);
            else
                base.Write(buffer, offset, count);
        }

        public override void SetLength(long value)
        {
            if (_onSetLength is not null)
                _onSetLength(this, value);
            else
                base.SetLength(value);
        }

        public override void Flush(bool flushToDisk)
        {
            _onFlush?.Invoke(flushToDisk);
            base.Flush(flushToDisk);
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
                _onDispose?.Invoke();
        }
    }
}
