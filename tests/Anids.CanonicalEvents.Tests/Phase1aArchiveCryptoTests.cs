using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class Phase1aArchiveCryptoTests
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static string TempPath(string tag = "p1a") =>
        Path.Combine(Path.GetTempPath(), $"anids-{tag}-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(params string[] paths)
    {
        foreach (var basePath in paths)
        {
            foreach (var suffix in new[] { "", ".anchor", ".tmp", ".anchor.tmp", ".purge-journal", ".meta", ".meta.tmp" })
            {
                var p = basePath + suffix;
                if (File.Exists(p))
                    File.Delete(p);
            }
        }
    }

    private static byte[] MakeKey(byte seed)
    {
        var key = new byte[32];
        for (var i = 0; i < key.Length; i++)
            key[i] = (byte)(seed + i);
        return key;
    }

    private static NativeArchiveEntry AppendStats(INativeArchive archive, int seq, DateTimeOffset? archivedAt = null) =>
        archive.Append(
            $$"""{"event_type":"stats","timestamp":"2026-11-30T10:00:{{seq:D2}}Z","packets_dropped":0}""",
            "s1", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a",
            archiveTimestampUtc: archivedAt);

    // -------------------------------------------------------------------------
    // SEC-01: Stripping ChainHash = null in HMAC mode must FAIL VerifyChain, Replay, and Reopen
    // -------------------------------------------------------------------------

    [Fact]
    public void Sec01_HmacArchive_RejectsUnchainedLegacyDowngrade_WhileSha256LegacyPrefixStillWorksWhenAllowed()
    {
        var path = TempPath("sec01");
        try
        {
            using var auth = new TestArchiveAuthContext();
            using var keyProvider = new InMemoryArchiveChainKeyProvider("k1", MakeKey(0x31));
            var hmacSigner = new HmacSha256ArchiveChainSigner(keyProvider);

            var store = new AppendOnlyFileNativeArchive(path, auth.Authenticator, chainSigner: hmacSigner);
            var admin = auth.OpenSession(store, ArchiveRole.Admin);

            var e1 = AppendStats(admin, 1);
            var e2 = AppendStats(admin, 2);
            var e3 = AppendStats(admin, 3);
            Assert.True(admin.VerifyChain().IsValid);

            // (a) PoC Attack: Attacker strips Sequence, PreviousChainHash, and ChainHash from ALL records
            // to downgrade the keyed HMAC archive to "unchained legacy" records without knowing the HMAC key!
            var stripped = new[] { e1, e2, e3 }
                .Select(e => e with { Sequence = 0, PreviousChainHash = null, ChainHash = null })
                .ToArray();
            File.WriteAllLines(path, stripped.Select(e => JsonSerializer.Serialize(e)), Utf8NoBom);

            var verifyAfterStrip = admin.VerifyChain();
            Assert.False(verifyAfterStrip.IsValid);

            var pipeline = new CanonicalNormalizationPipeline(admin, new IdempotentEventStore(), [new SensorHealthAdapter()]);
            Assert.Throws<ArchiveIntegrityException>(() => pipeline.ReplayArchive());

            // Reopening the tampered HMAC archive must NOT silently accept unchained records and append over them.
            var reopenedStore = new AppendOnlyFileNativeArchive(path, auth.Authenticator, chainSigner: hmacSigner);
            var reopenedAdmin = auth.OpenSession(reopenedStore, ArchiveRole.Admin);
            Assert.False(reopenedAdmin.VerifyChain().IsValid);
            Assert.Throws<ArchiveIntegrityException>(() => AppendStats(reopenedAdmin, 4));

            // (b) Negative/Legitimate Control: Unkeyed Sha256ArchiveChainSigner continues to read true pre-chain legacy prefix.
            var legacyCheck = ArchiveChain.Verify([stripped[0]], signer: Sha256ArchiveChainSigner.Instance);
            Assert.True(legacyCheck.IsValid);
            Assert.Equal(1, legacyCheck.LegacyEntries);
        }
        finally
        {
            Cleanup(path);
        }
    }

    // -------------------------------------------------------------------------
    // SEC-02a: Forging .anchor OR .purge-journal (Signing Oracle!) without HMAC key must FAIL
    // -------------------------------------------------------------------------

    [Fact]
    public void Sec02_HmacArchive_DetectsForgedAnchorAndPurgeJournalSigningOracle_WhileLegitimatePurgeAndRenamePass()
    {
        var path = TempPath("sec02-a");
        var movedPath = TempPath("sec02-moved");
        try
        {
            using var auth = new TestArchiveAuthContext();
            using var keyProvider = new InMemoryArchiveChainKeyProvider("k1", MakeKey(0x52));
            var hmacSigner = new HmacSha256ArchiveChainSigner(keyProvider);
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));

            var store = new AppendOnlyFileNativeArchive(path, auth.Authenticator, retention, hmacSigner);
            var admin = auth.OpenSession(store, ArchiveRole.Admin);

            var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
            var old = now.AddDays(-5);

            var e1 = AppendStats(admin, 1, old);
            var e2 = AppendStats(admin, 2, old);
            var e3 = AppendStats(admin, 3, now);
            var e4 = AppendStats(admin, 4, now);

            // (a) PoC Attack 1: Attacker deletes prefix e1..e2 and writes plain JSON .anchor using e2.ChainHash (publicly readable!).
            File.WriteAllLines(path, new[] { e3, e4 }.Select(e => JsonSerializer.Serialize(e)), Utf8NoBom);
            File.WriteAllText(path + ".anchor", JsonSerializer.Serialize(new ChainPoint(e2.Sequence, e2.ChainHash!)), Utf8NoBom);

            Assert.False(admin.VerifyChain().IsValid);
            var pipeline = new CanonicalNormalizationPipeline(admin, new IdempotentEventStore(), [new SensorHealthAdapter()]);
            Assert.Throws<ArchiveIntegrityException>(() => pipeline.ReplayArchive());

            // (b) PoC Attack 2 (Crash-Recovery Signing Oracle!): Attacker deletes forged .anchor, plants an unsigned .purge-journal
            // with NewAnchor = (2, e2.ChainHash), and restarts the archive hoping RecoverInterruptedPurge signs it for them!
            File.Delete(path + ".anchor");
            File.WriteAllText(
                path + ".purge-journal",
                JsonSerializer.Serialize(new { NewAnchor = new ChainPoint(e2.Sequence, e2.ChainHash!) }),
                Utf8NoBom);

            var oracleReopenStore = new AppendOnlyFileNativeArchive(path, auth.Authenticator, retention, hmacSigner);
            var oracleAdmin = auth.OpenSession(oracleReopenStore, ArchiveRole.Admin);
            Assert.False(oracleAdmin.VerifyChain().IsValid);

            // Restore clean 4-entry archive and perform a LEGITIMATE PurgeExpired!
            Cleanup(path);
            var cleanStore = new AppendOnlyFileNativeArchive(path, auth.Authenticator, retention, hmacSigner);
            var cleanAdmin = auth.OpenSession(cleanStore, ArchiveRole.Admin);
            AppendStats(cleanAdmin, 1, old);
            AppendStats(cleanAdmin, 2, old);
            AppendStats(cleanAdmin, 3, now);
            AppendStats(cleanAdmin, 4, now);

            Assert.Equal(2, cleanAdmin.PurgeExpired(now));
            Assert.True(cleanAdmin.VerifyChain().IsValid);

            // (c) Negative/Legitimate Control (Reviewer Note #3): Moving/renaming the archive files (.ndjson + .anchor + .meta)
            // to a new filesystem path must STILL verify cleanly because ArchiveStreamId is NOT tied to file path!
            File.Copy(path, movedPath, overwrite: true);
            File.Copy(path + ".anchor", movedPath + ".anchor", overwrite: true);
            if (File.Exists(path + ".meta"))
                File.Copy(path + ".meta", movedPath + ".meta", overwrite: true);

            var movedStore = new AppendOnlyFileNativeArchive(movedPath, auth.Authenticator, retention, hmacSigner);
            var movedAdmin = auth.OpenSession(movedStore, ArchiveRole.Admin);
            var movedVerify = movedAdmin.VerifyChain();
            Assert.True(movedVerify.IsValid);
            Assert.Equal(2, movedVerify.ChainedEntries);
        }
        finally
        {
            Cleanup(path, movedPath);
        }
    }

    // -------------------------------------------------------------------------
    // SEC-02b: Cross-Archive .anchor Transplant & Old-Generation .anchor Rollback must FAIL
    // -------------------------------------------------------------------------

    [Fact]
    public void Sec02_CrossArchiveAnchorTransplant_AndOldAnchorGenerationRollback_AreRejected()
    {
        var pathA = TempPath("sec02-streamA");
        var pathB = TempPath("sec02-streamB");
        try
        {
            using var auth = new TestArchiveAuthContext();
            using var keyProvider = new InMemoryArchiveChainKeyProvider("k1", MakeKey(0x77));
            var hmacSigner = new HmacSha256ArchiveChainSigner(keyProvider);
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));

            var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
            var old1 = now.AddDays(-10);
            var old2 = now.AddDays(-5);

            // Archive A and Archive B share the SAME HMAC key k1!
            var storeA = new AppendOnlyFileNativeArchive(pathA, auth.Authenticator, retention, hmacSigner);
            var adminA = auth.OpenSession(storeA, ArchiveRole.Admin);
            AppendStats(adminA, 1, old1);
            AppendStats(adminA, 2, old1);
            Assert.Equal(2, adminA.PurgeExpired(now)); // Archive A now has valid signed .anchor (Gen 1) and 0 entries.
            var savedAnchorGen1 = File.ReadAllText(pathA + ".anchor", Utf8NoBom);

            var storeB = new AppendOnlyFileNativeArchive(pathB, auth.Authenticator, retention, hmacSigner);
            var adminB = auth.OpenSession(storeB, ArchiveRole.Admin);
            AppendStats(adminB, 1, old1);
            AppendStats(adminB, 2, old1);
            Assert.Equal(2, adminB.PurgeExpired(now)); // Archive B also has valid signed .anchor (Gen 1) under SAME key k1!

            // (a) PoC Attack 1 (Cross-Archive Transplant): Attacker copies Archive B's valid signed .anchor onto Archive A!
            // Even though both archives are empty and signed by k1, ArchiveStreamId mismatch MUST reject B's anchor!
            File.Copy(pathB + ".anchor", pathA + ".anchor", overwrite: true);
            Assert.False(adminA.VerifyChain().IsValid);

            // Restore Archive A's genuine Gen-1 anchor, append records 3..4 (expired at old2), and run a second Purge (Gen 2)!
            File.WriteAllText(pathA + ".anchor", savedAnchorGen1, Utf8NoBom);
            Assert.True(adminA.VerifyChain().IsValid);

            AppendStats(adminA, 3, old2);
            AppendStats(adminA, 4, old2);
            Assert.Equal(2, adminA.PurgeExpired(now)); // Archive A is now at PurgeGeneration = 2 (Seq = 4, 0 entries).
            Assert.True(adminA.VerifyChain().IsValid);

            // (b) PoC Attack 2 (Same-Archive Anchor Generation Rollback): Attacker replays Archive A's genuine Gen-1 .anchor!
            // Because Archive A's signed .meta recorded CurrentPurgeGeneration = 2, replaying Gen-1 anchor MUST fail!
            File.WriteAllText(pathA + ".anchor", savedAnchorGen1, Utf8NoBom);
            Assert.False(adminA.VerifyChain().IsValid);

            // (c) PoC Attack 3 (.meta Deletion): Attacker deletes .meta hoping to bypass StreamId/Generation checks -> MUST fail!
            File.Delete(pathA + ".meta");
            Assert.False(adminA.VerifyChain().IsValid);
        }
        finally
        {
            Cleanup(pathA, pathB);
        }
    }

    // -------------------------------------------------------------------------
    // SEC-02c: Legitimate HMAC Crash Recovery via Signed .purge-journal & Independent Wire-Format Verification
    // -------------------------------------------------------------------------

    [Fact]
    public void Sec02_LegitimateSignedPurgeJournal_RecoversCrashUnderHmac_AndMatchesIndependentRawHmacComputation()
    {
        var path = TempPath("sec02-crash-ok");
        try
        {
            using var auth = new TestArchiveAuthContext();
            var rawKey = MakeKey(0x91);
            using var keyProvider = new InMemoryArchiveChainKeyProvider("rot-k1", rawKey);
            var hmacSigner = new HmacSha256ArchiveChainSigner(keyProvider);
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));

            var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
            var old = now.AddDays(-5);

            var store = new AppendOnlyFileNativeArchive(path, auth.Authenticator, retention, hmacSigner);
            var admin = auth.OpenSession(store, ArchiveRole.Admin);

            AppendStats(admin, 1, old);
            var e2 = AppendStats(admin, 2, old);
            var e3 = AppendStats(admin, 3, now);
            var e4 = AppendStats(admin, 4, now);

            // Read streamId from genuine .meta written at initialization.
            using var metaDocBefore = JsonDocument.Parse(File.ReadAllText(path + ".meta", Utf8NoBom));
            var streamId = metaDocBefore.RootElement.GetProperty("ArchiveStreamId").GetString()!;

            // Compute genuine signed .purge-journal independently via raw HMACSHA256 (simulating crash after data swap, before .anchor/.meta swap).
            static string Frame(params string[] parts) =>
                string.Concat(parts.Select(p => $"{p.Length.ToString(CultureInfo.InvariantCulture)}:{p}|"));

            var lastPurgedTicks = e2.ArchivedAtUtc.ToUniversalTime().UtcTicks;
            var rawJournalCanonical = Encoding.UTF8.GetBytes(Frame(
                "anids-purge-journal-v1",
                streamId,
                "1",
                "2",
                e2.ChainHash!,
                lastPurgedTicks.ToString(CultureInfo.InvariantCulture)));
            var journalMacHex = Convert.ToHexString(HMACSHA256.HashData(rawKey, rawJournalCanonical)).ToLowerInvariant();
            var genuineJournalJson = JsonSerializer.Serialize(new
            {
                NewAnchor = new ChainPoint(e2.Sequence, e2.ChainHash!),
                ArchiveStreamId = streamId,
                PurgeGeneration = 1L,
                LastPurgedArchivedAtUtcTicks = lastPurgedTicks,
                JournalTag = $"hmac-sha256:rot-k1:{journalMacHex}"
            });

            File.WriteAllLines(path, new[] { e3, e4 }.Select(e => JsonSerializer.Serialize(e)), Utf8NoBom);
            File.WriteAllText(path + ".purge-journal", genuineJournalJson, Utf8NoBom);

            // Reopening completes the interrupted HMAC purge cleanly!
            var reopenedStore = new AppendOnlyFileNativeArchive(path, auth.Authenticator, retention, hmacSigner);
            var reopenedAdmin = auth.OpenSession(reopenedStore, ArchiveRole.Admin);

            Assert.False(File.Exists(path + ".purge-journal"));
            Assert.True(File.Exists(path + ".anchor"));
            var verify = reopenedAdmin.VerifyChain();
            Assert.True(verify.IsValid);
            Assert.Equal(2, verify.ChainedEntries);

            // Independently verify on-disk .meta and .anchor tags using raw HMACSHA256 without calling ArchiveChain!
            using var metaDocAfter = JsonDocument.Parse(File.ReadAllText(path + ".meta", Utf8NoBom));
            Assert.Equal(1L, metaDocAfter.RootElement.GetProperty("CurrentPurgeGeneration").GetInt64());
            var expectedMetaTag = $"hmac-sha256:rot-k1:{Convert.ToHexString(HMACSHA256.HashData(rawKey, Encoding.UTF8.GetBytes(Frame("anids-meta-v1", streamId, "1")))).ToLowerInvariant()}";
            Assert.Equal(expectedMetaTag, metaDocAfter.RootElement.GetProperty("MetaTag").GetString());

            using var anchorDoc = JsonDocument.Parse(File.ReadAllText(path + ".anchor", Utf8NoBom));
            var expectedAnchorTag = $"hmac-sha256:rot-k1:{Convert.ToHexString(HMACSHA256.HashData(rawKey, Encoding.UTF8.GetBytes(Frame("anids-anchor-v1", streamId, "1", "2", e2.ChainHash!, lastPurgedTicks.ToString(CultureInfo.InvariantCulture))))).ToLowerInvariant()}";
            Assert.Equal(expectedAnchorTag, anchorDoc.RootElement.GetProperty("AnchorTag").GetString());
        }
        finally
        {
            Cleanup(path);
        }
    }

    // -------------------------------------------------------------------------
    // SEC-02d: Brand-new HMAC archive, first-write crash (after .meta before record 1), and key rotation across purge
    // -------------------------------------------------------------------------

    [Fact]
    public void Sec02_BrandNewArchive_FirstWriteCrashAfterMeta_AndKeyRotationAcrossPurge_AllWorkCleanly()
    {
        var pathNew = TempPath("sec02-new");
        var pathCrash = TempPath("sec02-crash-init");
        var pathRotate = TempPath("sec02-rotate");
        try
        {
            using var auth = new TestArchiveAuthContext();
            var k1 = MakeKey(0xA1);
            var k2 = MakeKey(0xB2);
            using var ringK1 = new InMemoryArchiveChainKeyProvider("k1", k1);
            using var ringK1K2 = new InMemoryArchiveChainKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = k1, ["k2"] = k2 });
            using var ringK2Only = new InMemoryArchiveChainKeyProvider("k2", k2);

            var signerK1 = new HmacSha256ArchiveChainSigner(ringK1);
            var signerK1K2 = new HmacSha256ArchiveChainSigner(ringK1K2);
            var signerK2Only = new HmacSha256ArchiveChainSigner(ringK2Only);
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));

            // 1. Brand-new empty HMAC archive (no .ndjson, no .anchor, no .meta yet) must verify valid and accept first append.
            var newStore = new AppendOnlyFileNativeArchive(pathNew, auth.Authenticator, retention, signerK1);
            var newAdmin = auth.OpenSession(newStore, ArchiveRole.Admin);
            Assert.True(newAdmin.VerifyChain().IsValid);
            Assert.Empty(newAdmin.ReplayAll());
            var firstRec = AppendStats(newAdmin, 1);
            Assert.Equal(1, firstRec.Sequence);
            Assert.True(File.Exists(pathNew + ".meta"));
            Assert.True(newAdmin.VerifyChain().IsValid);

            // 2. Simulated power loss right AFTER .meta (Gen 0) was written, BEFORE record 1 hit disk (or torn record 1 truncated to 0 bytes).
            File.Copy(pathNew + ".meta", pathCrash + ".meta", overwrite: true);
            File.WriteAllText(pathCrash, """{"RawRecordRef":"archive://s1/2026/11/30/record-000001","Sequence":""", Utf8NoBom);

            var crashReopenStore = new AppendOnlyFileNativeArchive(pathCrash, auth.Authenticator, retention, signerK1);
            var crashAdmin = auth.OpenSession(crashReopenStore, ArchiveRole.Admin);
            Assert.True(crashAdmin.VerifyChain().IsValid);
            Assert.Empty(crashAdmin.ReplayAll());
            var afterCrashRec = AppendStats(crashAdmin, 1);
            Assert.Equal(1, afterCrashRec.Sequence);
            Assert.Equal(ArchiveChain.Genesis, afterCrashRec.PreviousChainHash);
            Assert.True(crashAdmin.VerifyChain().IsValid);

            // 3. Key rotation across PurgeExpired: k1 signs records 1..2 and Purge Gen 1;
            //    reopen with (k1+k2, active k2) verifies old k1 .meta/.anchor, appends 3..4 with k2,
            //    and Purge Gen 2 re-signs .meta/.anchor with k2 so retiring k1 still verifies cleanly!
            var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
            var old = now.AddDays(-5);

            var rotStore1 = new AppendOnlyFileNativeArchive(pathRotate, auth.Authenticator, retention, signerK1);
            var rotAdmin1 = auth.OpenSession(rotStore1, ArchiveRole.Admin);
            AppendStats(rotAdmin1, 1, old);
            AppendStats(rotAdmin1, 2, old);
            Assert.Equal(2, rotAdmin1.PurgeExpired(now)); // Gen 1 signed with k1.

            var rotStore2 = new AppendOnlyFileNativeArchive(pathRotate, auth.Authenticator, retention, signerK1K2);
            var rotAdmin2 = auth.OpenSession(rotStore2, ArchiveRole.Admin);
            Assert.True(rotAdmin2.VerifyChain().IsValid); // Verifies k1-signed .meta and .anchor after rotation!
            AppendStats(rotAdmin2, 3, old);
            AppendStats(rotAdmin2, 4, now);
            Assert.True(rotAdmin2.VerifyChain().IsValid);
            Assert.Equal(1, rotAdmin2.PurgeExpired(now)); // Gen 2 re-signs .meta and .anchor with k2!

            // Now retire k1 completely: only record 4 (k2) + Gen-2 .anchor/.meta (k2) remain -> k2-only ring verifies valid!
            var rotStore3 = new AppendOnlyFileNativeArchive(pathRotate, auth.Authenticator, retention, signerK2Only);
            var rotAdmin3 = auth.OpenSession(rotStore3, ArchiveRole.Admin);
            var retiredVerify = rotAdmin3.VerifyChain();
            Assert.True(retiredVerify.IsValid);
            Assert.Equal(1, retiredVerify.ChainedEntries);
        }
        finally
        {
            Cleanup(pathNew, pathCrash, pathRotate);
        }
    }
}
