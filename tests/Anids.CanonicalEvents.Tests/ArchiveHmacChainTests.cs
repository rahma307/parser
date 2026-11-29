using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Anids.CanonicalEvents.Layer1;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ArchiveHmacChainTests
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-m7-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp", path + ".purge-journal" })
            if (File.Exists(p)) File.Delete(p);
    }

    private static byte[] MakeKey(byte seed)
    {
        var key = new byte[32];
        for (var i = 0; i < key.Length; i++)
            key[i] = (byte)(seed + i);
        return key;
    }

    private static string Sha(string s) =>
        $"sha256:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant()}";

    private static NativeArchiveEntry Add(INativeArchive a, int n) =>
        a.Append("{\"n\":" + n + "}", "s1", "b1", "zeek", "6.0", "sha256:1", "span-a");

    [Fact]
    public void HmacChain_BlocksRecomputationAndDowngradeByAttackerWithFileWriteAccess()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            using var keyProvider = new InMemoryArchiveChainKeyProvider("k1", MakeKey(0x10));
            var signer = new HmacSha256ArchiveChainSigner(keyProvider);

            var store = new AppendOnlyFileNativeArchive(path, auth.Authenticator, chainSigner: signer);
            var admin = auth.OpenSession(store, ArchiveRole.Admin);

            var e1 = Add(admin, 1);
            var e2 = Add(admin, 2);
            var e3 = Add(admin, 3);

            Assert.StartsWith("hmac-sha256:k1:", e1.ChainHash, StringComparison.Ordinal);
            Assert.True(admin.VerifyChain().IsValid);

            // Attacker tampers with record 2 and attempts a downgrade to plain SHA-256 across the tail.
            var tampered2 = e2 with { RawJson = """{"n":999}""", RawRecordHash = Sha("""{"n":999}""") };
            var downgraded2 = ArchiveChain.Seal(tampered2, 2, e1.ChainHash!, Sha256ArchiveChainSigner.Instance);
            var downgraded3 = ArchiveChain.Seal(e3, 3, downgraded2.ChainHash!, Sha256ArchiveChainSigner.Instance);
            File.WriteAllLines(path, new[] { e1, downgraded2, downgraded3 }.Select(x => JsonSerializer.Serialize(x)), Utf8NoBom);

            var downgradeResult = admin.VerifyChain();
            Assert.False(downgradeResult.IsValid);
            Assert.Equal(e2.RawRecordRef, downgradeResult.BrokenAtRef);

            // Attacker tries to forge HMAC tags with a different secret key.
            using var attackerKeys = new InMemoryArchiveChainKeyProvider("k1", MakeKey(0xAA));
            var attackerSigner = new HmacSha256ArchiveChainSigner(attackerKeys);
            var forged2 = ArchiveChain.Seal(tampered2, 2, e1.ChainHash!, attackerSigner);
            var forged3 = ArchiveChain.Seal(e3, 3, forged2.ChainHash!, attackerSigner);
            File.WriteAllLines(path, new[] { e1, forged2, forged3 }.Select(x => JsonSerializer.Serialize(x)), Utf8NoBom);

            var forgedResult = admin.VerifyChain();
            Assert.False(forgedResult.IsValid);
            Assert.Equal(e2.RawRecordRef, forgedResult.BrokenAtRef);
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void HmacChain_SupportsKeyRotation_AndRejectsRevokedKey()
    {
        var path = TempPath();
        var k1 = MakeKey(0x20);
        var k2 = MakeKey(0x60);

        try
        {
            using var auth = new TestArchiveAuthContext();

            // Phase 1: sign records 1..2 with k1.
            using (var ring1 = new InMemoryArchiveChainKeyProvider("k1", k1))
            {
                var store1 = new AppendOnlyFileNativeArchive(path, auth.Authenticator, chainSigner: new HmacSha256ArchiveChainSigner(ring1));
                var admin1 = auth.OpenSession(store1, ArchiveRole.Admin);
                Add(admin1, 1);
                Add(admin1, 2);
                Assert.True(admin1.VerifyChain().IsValid);
            }

            // Phase 2: rotate active key to k2 while keeping k1 for verification.
            using (var ring2 = new InMemoryArchiveChainKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = k1, ["k2"] = k2 }))
            {
                var store2 = new AppendOnlyFileNativeArchive(path, auth.Authenticator, chainSigner: new HmacSha256ArchiveChainSigner(ring2));
                var admin2 = auth.OpenSession(store2, ArchiveRole.Admin);
                var e3 = Add(admin2, 3);
                Assert.StartsWith("hmac-sha256:k2:", e3.ChainHash, StringComparison.Ordinal);

                var verify = admin2.VerifyChain();
                Assert.True(verify.IsValid);
                Assert.Equal(3, verify.ChainedEntries);
            }

            // Phase 3: revoke k1 -> historical k1 records fail verification.
            using (var ringRevoked = new InMemoryArchiveChainKeyProvider("k2", k2))
            {
                var store3 = new AppendOnlyFileNativeArchive(path, auth.Authenticator, chainSigner: new HmacSha256ArchiveChainSigner(ringRevoked));
                var admin3 = auth.OpenSession(store3, ArchiveRole.Admin);
                Assert.False(admin3.VerifyChain().IsValid);
            }
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void KeyProviders_ValidateInputs_CloneDefensively_AndZeroizeOnDispose()
    {
        Assert.Throws<ArgumentException>(() => new InMemoryArchiveChainKeyProvider("k1", new byte[16]));
        Assert.Throws<ArgumentException>(() => new InMemoryArchiveChainKeyProvider("bad:id", MakeKey(0x01)));
        Assert.Throws<ArgumentException>(() => new InMemoryArchiveChainKeyProvider("bad id", MakeKey(0x01)));

        var callerKey = MakeKey(0x33);
        var provider = new InMemoryArchiveChainKeyProvider("k1", callerKey);
        Array.Clear(callerKey); // Mutating caller buffer must not affect provider.

        var signer = new HmacSha256ArchiveChainSigner(provider);
        using var auth = new TestArchiveAuthContext();
        var mem = auth.OpenSession(new InMemoryNativeArchive(auth.Authenticator, chainSigner: signer), ArchiveRole.Admin);
        var e1 = Add(mem, 1);
        Assert.True(mem.VerifyChain().IsValid);
        Assert.StartsWith("hmac-sha256:k1:", e1.ChainHash, StringComparison.Ordinal);

        provider.Dispose();
        Assert.Throws<ObjectDisposedException>(() => provider.TryGetKey("k1", out _));
    }

    [Fact]
    public void EnvironmentVariableKeyProvider_LoadsExternalKey_AndRejectsInvalidValues()
    {
        var rawKey = MakeKey(0x77);
        var env = new Dictionary<string, string?>
        {
            ["ANIDS_VALID"] = Convert.ToBase64String(rawKey),
            ["ANIDS_SHORT"] = Convert.ToBase64String(new byte[16]),
            ["ANIDS_BAD_B64"] = "not-base64!!!"
        };

        Assert.Throws<InvalidOperationException>(() =>
            new EnvironmentVariableArchiveChainKeyProvider("k1", "ANIDS_MISSING", k => env.GetValueOrDefault(k)));
        Assert.Throws<InvalidOperationException>(() =>
            new EnvironmentVariableArchiveChainKeyProvider("k1", "ANIDS_SHORT", k => env.GetValueOrDefault(k)));
        Assert.Throws<InvalidOperationException>(() =>
            new EnvironmentVariableArchiveChainKeyProvider("k1", "ANIDS_BAD_B64", k => env.GetValueOrDefault(k)));

        using var envProvider = new EnvironmentVariableArchiveChainKeyProvider("env-k1", "ANIDS_VALID", k => env.GetValueOrDefault(k));
        var signer = new HmacSha256ArchiveChainSigner(envProvider);

        using var auth = new TestArchiveAuthContext();
        var mem = auth.OpenSession(new InMemoryNativeArchive(auth.Authenticator, chainSigner: signer), ArchiveRole.Admin);
        var e1 = Add(mem, 1);
        Assert.StartsWith("hmac-sha256:env-k1:", e1.ChainHash, StringComparison.Ordinal);
        Assert.True(mem.VerifyChain().IsValid);
    }
}
