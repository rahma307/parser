using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ArchiveAuthorizationTests
{
    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-h5-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp" })
            if (File.Exists(p)) File.Delete(p);
    }

    private static NativeArchiveEntry AppendStats(IVerifiedNativeArchive session, int secondOffset, DateTimeOffset? archivedAt = null)
    {
        var json = $$"""{"event_type":"stats","timestamp":"2026-11-24T00:00:{{secondOffset:D2}}Z","packets_dropped":0}""";
        return session.Append(json, "s1", "b1", "suricata", "8.0.0", "sha256:cfg", "span-a", archiveTimestampUtc: archivedAt);
    }

    [Fact]
    public void EcdsaKeys_AcceptNistP256_AndRejectNonP256CurvesEvenWhenKeySizeIs256()
    {
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issuer = new EcdsaArchiveTokenIssuer(p256);
        using var authenticator = new EcdsaArchiveAuthenticator(p256.ExportSubjectPublicKeyInfo());
        var token = issuer.Issue("p256-actor", ArchiveRole.Analyst, TimeSpan.FromMinutes(15));
        var principal = authenticator.Authenticate(token);
        Assert.Equal("p256-actor", principal.ActorId);
        Assert.Equal(ArchiveRole.Analyst, principal.Role);

        using var secp256k1 = ECDsa.Create(ECCurve.CreateFromOid(new Oid("1.3.132.0.10", "secP256k1")));
        Assert.Equal(256, secp256k1.KeySize);
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveTokenIssuer(secp256k1));
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveAuthenticator(secp256k1.ExportSubjectPublicKeyInfo()));

        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveTokenIssuer(p384));
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveAuthenticator(p384.ExportSubjectPublicKeyInfo()));

        // Missing OID even when FriendlyName claims "nistP256" -> must reject.
        using var missingOidSpoofedName = new SpoofedCurveEcdsa(p256, new Oid(null, "nistP256"));
        Assert.Equal(256, missingOidSpoofedName.KeySize);
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveTokenIssuer(missingOidSpoofedName));

        // Mismatched OID even when FriendlyName claims "nistP256" -> must reject.
        using var mismatchedOidSpoofedName = new SpoofedCurveEcdsa(p256, new Oid("1.3.132.0.10", "nistP256"));
        Assert.Equal(256, mismatchedOidSpoofedName.KeySize);
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveTokenIssuer(mismatchedOidSpoofedName));

        // Explicit P-256 curve parameters without named curve OID (IsNamed == false, Oid missing) -> must reject in both Issuer and Authenticator.
        var explicitParams = p256.ExportExplicitParameters(includePrivateParameters: true);
        Assert.False(explicitParams.Curve.IsNamed);
        using var explicitKeyNoOid = ECDsa.Create(explicitParams);
        Assert.Equal(256, explicitKeyNoOid.KeySize);
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveTokenIssuer(explicitKeyNoOid));
        Assert.Throws<ArgumentException>(() => new EcdsaArchiveAuthenticator(explicitKeyNoOid.ExportSubjectPublicKeyInfo()));
    }

    private sealed class SpoofedCurveEcdsa(ECDsa inner, Oid overrideOid) : ECDsa
    {
        public override int KeySize => inner.KeySize;

        public override ECParameters ExportParameters(bool includePrivateParameters)
        {
            var parameters = inner.ExportParameters(includePrivateParameters);
            parameters.Curve = ECCurve.CreateFromOid(overrideOid);
            return parameters;
        }

        public override byte[] SignHash(byte[] hash) => inner.SignHash(hash);

        public override bool VerifyHash(byte[] hash, byte[] signature) => inner.VerifyHash(hash, signature);
    }

    [Fact]
    public void Authenticator_AcceptsPublicSpkiOnly_RejectsPrivateKeys_AndIsIndependentFromIssuerLifetime()
    {
        var t0 = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        var timeProvider = new TestTimeProvider(t0);
        byte[] exportedSpki;
        ArchiveToken validToken;

        EcdsaArchiveAuthenticator authenticator;
        using (var issuer = EcdsaArchiveTokenIssuer.CreateEphemeral(timeProvider))
        {
            exportedSpki = issuer.ExportPublicKeySpki();
            validToken = issuer.Issue("analyst-1", ArchiveRole.Analyst, TimeSpan.FromMinutes(30));
            authenticator = new EcdsaArchiveAuthenticator(exportedSpki, timeProvider);
        } // Issuer (and its private key) disposed here.

        using (authenticator)
        {
            // Mutate caller's SPKI buffer to prove Authenticator imported its own isolated copy.
            Array.Clear(exportedSpki, 0, exportedSpki.Length);

            // Authenticator API exposes only verification + Dispose, never token issuance or ECDsa acceptance.
            Assert.False(typeof(IArchiveTokenIssuer).IsAssignableFrom(typeof(EcdsaArchiveAuthenticator)));
            var publicMethods = typeof(EcdsaArchiveAuthenticator)
                .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                .Select(m => m.Name)
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray();
            Assert.Equal(new[] { nameof(IArchiveAuthenticator.Authenticate), nameof(IDisposable.Dispose) }, publicMethods);

            foreach (var ctor in typeof(EcdsaArchiveAuthenticator).GetConstructors(BindingFlags.Public | BindingFlags.Instance))
            {
                Assert.DoesNotContain(ctor.GetParameters(), p =>
                    p.ParameterType == typeof(ECDsa) ||
                    p.ParameterType == typeof(IArchiveTokenIssuer));
            }

            // Authenticator still verifies tokens cleanly even after Issuer has been disposed.
            var principal = authenticator.Authenticate(validToken);
            Assert.Equal("analyst-1", principal.ActorId);
            Assert.Equal(ArchiveRole.Analyst, principal.Role);
        }

        // Reject PKCS#8 private key passed to public-key-only SPKI constructor.
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pkcs8PrivateKey = p256.ExportPkcs8PrivateKey();
        Assert.ThrowsAny<CryptographicException>(() => new EcdsaArchiveAuthenticator(pkcs8PrivateKey));
    }

    [Fact]
    public void CanonicalPayload_MatchesFixedUtf8TestVector_IndependentlyOfCulture()
    {
        var t0 = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero); // UtcTicks = 639315504000000000
        var expiresAt = t0.AddMinutes(30);                                     // UtcTicks = 639315522000000000
        const string fixedTokenId = "0123456789abcdef0123456789abcdef";
        const string arabicActorId = "محلل-1"; // 6 UTF-16 chars, 10 UTF-8 bytes
        Assert.Equal(6, arabicActorId.Length);
        Assert.Equal(10, Encoding.UTF8.GetByteCount(arabicActorId));

        const string hardcodedCanonicalVector =
            "22:anids-archive-token-v1|32:0123456789abcdef0123456789abcdef|10:محلل-1|1:2|18:639315504000000000|18:639315522000000000|";
        var hardcodedVectorBytes = Encoding.UTF8.GetBytes(hardcodedCanonicalVector);

        var timeProvider = new TestTimeProvider(t0);
        var previousCulture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("ar-EG");

            // 1. Independently signed hardcoded vector is accepted by EcdsaArchiveAuthenticator.
            using var rawKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var authenticator = new EcdsaArchiveAuthenticator(rawKey.ExportSubjectPublicKeyInfo(), timeProvider);
            var sigHex = Convert.ToHexString(rawKey.SignData(
                hardcodedVectorBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation)).ToLowerInvariant();

            var vectorToken = new ArchiveToken(fixedTokenId, arabicActorId, ArchiveRole.Analyst, t0, expiresAt, sigHex);
            var authenticated = authenticator.Authenticate(vectorToken);
            Assert.Equal(arabicActorId, authenticated.ActorId);
            Assert.Equal(ArchiveRole.Analyst, authenticated.Role);

            // 2. EcdsaArchiveTokenIssuer.Issue produces signatures matching the exact UTF-8 byte-length format.
            using var issuer = new EcdsaArchiveTokenIssuer(rawKey, timeProvider);
            var issuedToken = issuer.Issue(arabicActorId, ArchiveRole.Analyst, TimeSpan.FromMinutes(30));
            var issuedCanonicalText =
                $"22:anids-archive-token-v1|{Encoding.UTF8.GetByteCount(issuedToken.TokenId)}:{issuedToken.TokenId}|10:{arabicActorId}|1:2|18:639315504000000000|18:639315522000000000|";
            var sigBytes = Convert.FromHexString(issuedToken.Signature);
            Assert.Equal(64, sigBytes.Length);
            Assert.Equal(issuedToken.Signature.ToLowerInvariant(), issuedToken.Signature);
            Assert.True(rawKey.VerifyData(
                Encoding.UTF8.GetBytes(issuedCanonicalText),
                sigBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }
        finally
        {
            CultureInfo.CurrentCulture = previousCulture;
        }
    }

    [Fact]
    public void Authenticate_RejectsMalformedNonGuidNonLowerHexTamperedWrongKeyAndInvalidIssuerInputs()
    {
        using var auth = new TestArchiveAuthContext();
        using var otherAuth = new TestArchiveAuthContext();

        var validIngestor = auth.Issue(ArchiveRole.Ingestor, "ingestor-1");
        var validAdmin = auth.Issue(ArchiveRole.Admin, "admin-1");

        // Issuer input validation
        Assert.ThrowsAny<ArgumentException>(() => auth.Issuer.Issue(null!, ArchiveRole.Analyst, TimeSpan.FromMinutes(10)));
        Assert.Throws<ArgumentException>(() => auth.Issuer.Issue("", ArchiveRole.Analyst, TimeSpan.FromMinutes(10)));
        Assert.Throws<ArgumentException>(() => auth.Issuer.Issue("   ", ArchiveRole.Analyst, TimeSpan.FromMinutes(10)));
        Assert.Throws<ArgumentOutOfRangeException>(() => auth.Issuer.Issue("actor", (ArchiveRole)0, TimeSpan.FromMinutes(10)));

        // Constructor policy bounds validation
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = p256.ExportSubjectPublicKeyInfo();
        Assert.Throws<ArgumentOutOfRangeException>(() => EcdsaArchiveTokenIssuer.CreateEphemeral(maxTokenLifetime: TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => EcdsaArchiveTokenIssuer.CreateEphemeral(maxTokenLifetime: TimeSpan.FromSeconds(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EcdsaArchiveTokenIssuer(p256, maxTokenLifetime: TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EcdsaArchiveAuthenticator(spki, maxTokenLifetime: TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EcdsaArchiveAuthenticator(spki, maxTokenLifetime: TimeSpan.FromSeconds(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EcdsaArchiveAuthenticator(spki, maxFutureClockSkew: TimeSpan.FromSeconds(-1)));

        // Null, empty, non-GUID-N TokenId, uppercase hex Signature, malformed hex
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(null!));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { TokenId = "" }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { TokenId = " " + validIngestor.TokenId }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { TokenId = Guid.NewGuid().ToString("D") }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { TokenId = validIngestor.TokenId.ToUpperInvariant() }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { ActorId = "   " }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { Signature = "" }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { Signature = "not-hex" }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { Signature = "00" }));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(validIngestor with { Signature = validIngestor.Signature.ToUpperInvariant() }));

        // Cross-payload valid signature swap
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { Signature = validAdmin.Signature }));

        // Mutating ANY field invalidates signature
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { Role = ArchiveRole.Admin }));
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { ActorId = "ingestor-2" }));
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { TokenId = Guid.NewGuid().ToString("N") }));
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { IssuedAtUtc = validIngestor.IssuedAtUtc.AddSeconds(-1) }));
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { ExpiresAtUtc = validIngestor.ExpiresAtUtc.AddMinutes(5) }));

        // Wrong signing key
        var otherKeyToken = otherAuth.Issue(ArchiveRole.Admin, "admin-other");
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(otherKeyToken));

        // Undefined enum roles (0 and 99)
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { Role = (ArchiveRole)0 }));
        Assert.Throws<UnauthorizedAccessException>(() =>
            auth.Authenticator.Authenticate(validIngestor with { Role = (ArchiveRole)99 }));
    }

    [Fact]
    public void Authenticate_RejectsNonCanonicalTokenId_EvenWithValidSignature()
    {
        var t0 = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        var expiresAt = t0.AddMinutes(30);
        var timeProvider = new TestTimeProvider(t0);

        using var rawKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var authenticator = new EcdsaArchiveAuthenticator(rawKey.ExportSubjectPublicKeyInfo(), timeProvider);

        var nonCanonicalTokenIds = new[]
        {
            Guid.NewGuid().ToString("D"),                  // contains hyphens
            Guid.NewGuid().ToString("N").ToUpperInvariant() // uppercase hex
        };

        foreach (var badTokenId in nonCanonicalTokenIds)
        {
            var payloadText =
                $"22:anids-archive-token-v1|" +
                $"{Encoding.UTF8.GetByteCount(badTokenId)}:{badTokenId}|" +
                $"7:actor-1|" +
                $"1:2|" +
                $"18:{t0.UtcTicks.ToString(CultureInfo.InvariantCulture)}|" +
                $"18:{expiresAt.UtcTicks.ToString(CultureInfo.InvariantCulture)}|";
            var payloadBytes = Encoding.UTF8.GetBytes(payloadText);
            var sigBytes = rawKey.SignData(payloadBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            Assert.True(rawKey.VerifyData(payloadBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

            var signedBadToken = new ArchiveToken(badTokenId, "actor-1", ArchiveRole.Analyst, t0, expiresAt, Convert.ToHexString(sigBytes).ToLowerInvariant());
            Assert.Throws<UnauthorizedAccessException>(() => authenticator.Authenticate(signedBadToken));
        }
    }

    [Fact]
    public void Authenticate_RejectsNonPositiveLifetimeWindow_EvenWithValidSignature()
    {
        var issuedAt = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        // Set nowUtc earlier than ExpiresAtUtc (with clock skew tolerance) so rejection proves ExpiresAtUtc > IssuedAtUtc check, not expiry.
        var timeProvider = new TestTimeProvider(issuedAt.AddMinutes(-2));

        using var rawKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var authenticator = new EcdsaArchiveAuthenticator(
            rawKey.ExportSubjectPublicKeyInfo(),
            timeProvider,
            maxFutureClockSkew: TimeSpan.FromMinutes(5));

        var invalidWindows = new[]
        {
            issuedAt,                 // ExpiresAtUtc == IssuedAtUtc
            issuedAt.AddMinutes(-1)   // ExpiresAtUtc < IssuedAtUtc
        };

        foreach (var badExpiresAt in invalidWindows)
        {
            const string tokenId = "0123456789abcdef0123456789abcdef";
            var payloadText =
                $"22:anids-archive-token-v1|" +
                $"32:{tokenId}|" +
                $"7:actor-1|" +
                $"1:2|" +
                $"18:{issuedAt.UtcTicks.ToString(CultureInfo.InvariantCulture)}|" +
                $"18:{badExpiresAt.UtcTicks.ToString(CultureInfo.InvariantCulture)}|";
            var payloadBytes = Encoding.UTF8.GetBytes(payloadText);
            var sigBytes = rawKey.SignData(payloadBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            Assert.True(rawKey.VerifyData(payloadBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

            var signedBadWindow = new ArchiveToken(tokenId, "actor-1", ArchiveRole.Analyst, issuedAt, badExpiresAt, Convert.ToHexString(sigBytes).ToLowerInvariant());
            Assert.Throws<UnauthorizedAccessException>(() => authenticator.Authenticate(signedBadWindow));
        }
    }

    [Fact]
    public void Authenticate_EnforcesIssuedAtExpiryAndLogicalLifetimeBounds()
    {
        var t0 = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        using var auth = new TestArchiveAuthContext(initialUtc: t0, maxTokenLifetime: TimeSpan.FromHours(4), maxFutureClockSkew: TimeSpan.Zero);

        // Issuer rejects non-positive or excessive lifetimes
        Assert.Throws<ArgumentOutOfRangeException>(() => auth.Issuer.Issue("a", ArchiveRole.Analyst, TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => auth.Issuer.Issue("a", ArchiveRole.Analyst, TimeSpan.FromMinutes(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => auth.Issuer.Issue("a", ArchiveRole.Analyst, TimeSpan.FromHours(5)));

        // Valid 1-hour token issued at t0
        var token = auth.Issue(ArchiveRole.Analyst, lifetime: TimeSpan.FromHours(1));
        Assert.Equal(ArchiveRole.Analyst, auth.Authenticator.Authenticate(token).Role);

        // Future IssuedAtUtc (clock moved back by 1 second, zero skew allowed) -> rejected
        auth.TimeProvider.SetUtcNow(t0.AddSeconds(-1));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(token));

        // Back to valid window -> accepted
        auth.TimeProvider.SetUtcNow(t0.AddMinutes(30));
        Assert.Equal(ArchiveRole.Analyst, auth.Authenticator.Authenticate(token).Role);

        // At exact expiration -> rejected
        auth.TimeProvider.SetUtcNow(t0.AddHours(1));
        Assert.Throws<UnauthorizedAccessException>(() => auth.Authenticator.Authenticate(token));

        // Token crafted with excessive lifetime by a permissive issuer -> rejected by stricter authenticator
        using var permissiveIssuer = EcdsaArchiveTokenIssuer.CreateEphemeral(auth.TimeProvider, maxTokenLifetime: TimeSpan.FromDays(365));
        using var strictAuth = new EcdsaArchiveAuthenticator(permissiveIssuer.ExportPublicKeySpki(), auth.TimeProvider, maxTokenLifetime: TimeSpan.FromHours(4));
        var longLivedToken = permissiveIssuer.Issue("admin", ArchiveRole.Admin, TimeSpan.FromDays(30));
        Assert.Throws<UnauthorizedAccessException>(() => strictAuth.Authenticate(longLivedToken));
    }

    [Fact]
    public void ExpiredSession_CannotPerformSubsequentOperations_OnFileOrMemoryStore()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var stores = new IArchiveStore[]
            {
                TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator),
                TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator)
            };

            foreach (var store in stores)
            {
                var ingestor = auth.OpenSession(store, ArchiveRole.Ingestor, "sensor-writer", TimeSpan.FromMinutes(10));
                var e1 = AppendStats(ingestor, 1);
                Assert.Equal(1, e1.Sequence);

                auth.TimeProvider.Advance(TimeSpan.FromMinutes(10));

                Assert.Throws<UnauthorizedAccessException>(() => AppendStats(ingestor, 2));

                // Rewind for the next store iteration in the loop
                auth.TimeProvider.Advance(TimeSpan.FromMinutes(-10));
            }
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void RoleMatrix_EnforcesLeastPrivilege_OnFileAndMemoryStores()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var retention = new RetentionPolicy(TimeSpan.FromDays(1));
            var stores = new IArchiveStore[]
            {
                TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator, retention),
                TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention)
            };

            foreach (var store in stores)
            {
                var ingestor = auth.OpenSession(store, ArchiveRole.Ingestor, "ingestor-1");
                var analyst = auth.OpenSession(store, ArchiveRole.Analyst, "analyst-1");
                var admin = auth.OpenSession(store, ArchiveRole.Admin, "admin-1");

                var old = auth.TimeProvider.GetUtcNow().AddDays(-5);
                AppendStats(ingestor, 1, archivedAt: old);
                var e2 = AppendStats(ingestor, 2);

                // Ingestor: Append only; Read, Replay, Purge must fail.
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.GetByRef(e2.RawRecordRef));
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.GetChainHead());
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.VerifyChain());
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.ReplayAll());
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.ReplayAll(new ChainPoint(2, e2.ChainHash!)));
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.ReplayVerifiedSnapshot());
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.PurgeExpired(auth.TimeProvider.GetUtcNow()));

                // Analyst: Read & Replay succeed; Append & Purge must fail.
                Assert.NotNull(analyst.GetByRef(e2.RawRecordRef));
                Assert.Equal(2, analyst.GetChainHead()!.Sequence);
                Assert.True(analyst.VerifyChain().IsValid);
                Assert.Equal(2, analyst.ReplayAll().Count);
                Assert.Equal(2, analyst.ReplayAll(new ChainPoint(2, e2.ChainHash!)).Count);
                Assert.Equal(2, analyst.ReplayVerifiedSnapshot().Entries.Count);
                Assert.Throws<UnauthorizedAccessException>(() => AppendStats(analyst, 3));
                Assert.Throws<UnauthorizedAccessException>(() => analyst.PurgeExpired(auth.TimeProvider.GetUtcNow()));

                // Pipeline with Analyst session succeeds without Admin privileges.
                var eventStore = new IdempotentEventStore();
                var pipeline = new CanonicalNormalizationPipeline(analyst, eventStore, [new SensorHealthAdapter()]);
                Assert.Equal(2, pipeline.ReplayArchive().Count);
                Assert.Equal(2, eventStore.GetAll().Count);

                // Pipeline with Ingestor session fails closed.
                var ingestorPipeline = new CanonicalNormalizationPipeline(ingestor, new IdempotentEventStore(), [new SensorHealthAdapter()]);
                Assert.Throws<UnauthorizedAccessException>(() => ingestorPipeline.ReplayArchive());

                // Admin: Append, Read, Replay, Purge all succeed.
                Assert.Equal(1, admin.PurgeExpired(auth.TimeProvider.GetUtcNow()));
                Assert.Single(admin.ReplayAll());
                var e3 = AppendStats(admin, 3);
                Assert.Equal(3, e3.Sequence);
            }
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void FailedAuthenticationOrAuthorization_LeavesArchiveStateCompletelyUnchanged()
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            using var rogueAuth = new TestArchiveAuthContext();

            var retention = new RetentionPolicy(TimeSpan.FromDays(1));
            var stores = new IArchiveStore[]
            {
                TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator, retention),
                TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator, retention)
            };

            foreach (var store in stores)
            {
                var admin = auth.OpenSession(store, ArchiveRole.Admin, "admin-seed");
                var analyst = auth.OpenSession(store, ArchiveRole.Analyst, "analyst-1");
                var ingestor = auth.OpenSession(store, ArchiveRole.Ingestor, "ingestor-1");

                var old = auth.TimeProvider.GetUtcNow().AddDays(-5);
                AppendStats(admin, 1, archivedAt: old);
                var e2 = AppendStats(admin, 2);
                var expectedHead = admin.GetChainHead();
                var expectedEntries = admin.ReplayAll();

                void AssertStateUnchanged()
                {
                    var verifier = auth.OpenSession(store, ArchiveRole.Admin, "admin-check");
                    var currentEntries = verifier.ReplayAll();
                    Assert.Equal(2, currentEntries.Count);
                    Assert.Equal(expectedEntries, currentEntries);
                    Assert.Equal(expectedHead, verifier.GetChainHead());
                    Assert.True(verifier.VerifyChain().IsValid);
                }

                // 1. Rogue/forged OpenSession fails without mutating anything.
                Assert.Throws<UnauthorizedAccessException>(() => store.OpenSession(rogueAuth.Issue(ArchiveRole.Admin)));
                AssertStateUnchanged();

                // 2. Unauthorized Analyst Append fails without side effects.
                Assert.Throws<UnauthorizedAccessException>(() => AppendStats(analyst, 3));
                AssertStateUnchanged();

                // 3. Unauthorized Analyst Purge fails without side effects.
                Assert.Throws<UnauthorizedAccessException>(() => analyst.PurgeExpired(auth.TimeProvider.GetUtcNow()));
                AssertStateUnchanged();

                // 4. Unauthorized Ingestor Purge fails without side effects.
                Assert.Throws<UnauthorizedAccessException>(() => ingestor.PurgeExpired(auth.TimeProvider.GetUtcNow()));
                AssertStateUnchanged();

                // 5. Expired Admin session cannot purge or append without side effects.
                var shortAdminToken = auth.Issue(ArchiveRole.Admin, "short-admin", TimeSpan.FromSeconds(5));
                var shortAdmin = store.OpenSession(shortAdminToken);
                auth.TimeProvider.Advance(TimeSpan.FromSeconds(10));
                Assert.Throws<UnauthorizedAccessException>(() => shortAdmin.PurgeExpired(auth.TimeProvider.GetUtcNow()));
                AssertStateUnchanged();

                Assert.Throws<UnauthorizedAccessException>(() => AppendStats(shortAdmin, 3));
                AssertStateUnchanged();

                // Sequence did not drift across all rejected operations.
                var verifyAdmin = auth.OpenSession(store, ArchiveRole.Admin, "admin-verify");
                var e3 = AppendStats(verifyAdmin, 3);
                Assert.Equal(3, e3.Sequence);
                Assert.Equal(e2.ChainHash, e3.PreviousChainHash);
            }
        }
        finally { Cleanup(path); }
    }

    [Fact]
    public void ArchiveStores_EnforceIsolation_AndPreventConsumerPolicyOrIssuerInjection()
    {
        var path = TempPath();
        try
        {
            // Constructors reject null authenticator
            Assert.Throws<ArgumentNullException>(() => new InMemoryNativeArchive(null!));
            Assert.Throws<ArgumentNullException>(() => new AppendOnlyFileNativeArchive(path, null!));

            // RoleBasedArchiveAccessPolicy must be sealed
            Assert.True(typeof(RoleBasedArchiveAccessPolicy).IsSealed);

            var storeTypes = new[] { typeof(AppendOnlyFileNativeArchive), typeof(InMemoryNativeArchive) };
            foreach (var type in storeTypes)
            {
                Assert.True(typeof(IArchiveStore).IsAssignableFrom(type));
                Assert.False(typeof(INativeArchive).IsAssignableFrom(type));
                Assert.False(typeof(IVerifiedNativeArchive).IsAssignableFrom(type));

                // No public constructor accepts IArchiveAccessPolicy or IArchiveTokenIssuer
                foreach (var ctor in type.GetConstructors(BindingFlags.Public | BindingFlags.Instance))
                {
                    Assert.DoesNotContain(ctor.GetParameters(), p =>
                        p.ParameterType == typeof(IArchiveAccessPolicy) ||
                        p.ParameterType == typeof(IArchiveTokenIssuer));
                }

                // No public operational methods bypass OpenSession
                var publicMethods = type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                    .Select(m => m.Name)
                    .ToArray();
                Assert.Single(publicMethods);
                Assert.Equal(nameof(IArchiveStore.OpenSession), publicMethods[0]);
            }
        }
        finally { Cleanup(path); }
    }
}
