using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Tests;

internal sealed class TestTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;

    public TestTimeProvider(DateTimeOffset initialUtc)
    {
        _utcNow = initialUtc.ToUniversalTime();
    }

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

    public void SetUtcNow(DateTimeOffset utcNow) => _utcNow = utcNow.ToUniversalTime();
}

internal sealed class TestArchiveAuthContext : IDisposable
{
    public TestTimeProvider TimeProvider { get; }
    public EcdsaArchiveTokenIssuer Issuer { get; }
    public EcdsaArchiveAuthenticator Authenticator { get; }

    public TestArchiveAuthContext(DateTimeOffset? initialUtc = null, TimeSpan? maxTokenLifetime = null, TimeSpan? maxFutureClockSkew = null)
    {
        TimeProvider = new TestTimeProvider(initialUtc ?? new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero));
        Issuer = EcdsaArchiveTokenIssuer.CreateEphemeral(TimeProvider, maxTokenLifetime);

        // Always instantiate from an exported SPKI byte copy, never sharing the Issuer or its ECDsa key handle.
        var spkiCopy = Issuer.ExportPublicKeySpki();
        Authenticator = new EcdsaArchiveAuthenticator(
            spkiCopy,
            TimeProvider,
            maxFutureClockSkew: maxFutureClockSkew,
            maxTokenLifetime: maxTokenLifetime);
    }

    public ArchiveToken Issue(ArchiveRole role, string actorId = "test-actor", TimeSpan? lifetime = null) =>
        Issuer.Issue(actorId, role, lifetime ?? TimeSpan.FromHours(1));

    public IVerifiedNativeArchive OpenSession(IArchiveStore store, ArchiveRole role, string actorId = "test-actor", TimeSpan? lifetime = null) =>
        store.OpenSession(Issue(role, actorId, lifetime));

    public static AppendOnlyFileNativeArchive CreateFileStore(
        string path,
        IArchiveAuthenticator authenticator,
        RetentionPolicy? retentionPolicy = null) =>
        new(path, authenticator, retentionPolicy);

    public static InMemoryNativeArchive CreateMemoryStore(
        IArchiveAuthenticator authenticator,
        RetentionPolicy? retentionPolicy = null) =>
        new(authenticator, retentionPolicy);

    public void Dispose()
    {
        Authenticator.Dispose();
        Issuer.Dispose();
    }
}
