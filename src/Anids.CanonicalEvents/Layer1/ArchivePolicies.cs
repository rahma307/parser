//namespace Anids.CanonicalEvents.Layer1;

//public enum ArchiveOperation
//{
//    Append,
//    Read,
//    Replay,
//    Purge
//}

//public sealed record RetentionPolicy(
//    TimeSpan MaxRetentionAge
//)
//{
//    public bool IsExpired(NativeArchiveEntry entry, DateTimeOffset nowUtc) =>
//        (nowUtc.ToUniversalTime() - entry.ArchivedAtUtc.ToUniversalTime()) > MaxRetentionAge;
//}

//public interface IArchiveAccessPolicy
//{
//    bool IsAuthorized(string actorRole, ArchiveOperation operation);
//}

//public sealed class RoleBasedArchiveAccessPolicy : IArchiveAccessPolicy
//{
//    private static readonly Dictionary<string, HashSet<ArchiveOperation>> RolePermissions = new(StringComparer.OrdinalIgnoreCase)
//    {
//        ["ingestor"] = [ArchiveOperation.Append],
//        ["analyst"] = [ArchiveOperation.Read, ArchiveOperation.Replay],
//        ["admin"] = [ArchiveOperation.Append, ArchiveOperation.Read, ArchiveOperation.Replay, ArchiveOperation.Purge]
//    };

//    public bool IsAuthorized(string actorRole, ArchiveOperation operation) =>
//        RolePermissions.TryGetValue(actorRole, out var perms) && perms.Contains(operation);
//}

//public interface INativeArchive
//{
//    NativeArchiveEntry Append(
//        string rawJson,
//        string sensorId,
//        string sensorEpoch,
//        string sensorProduct,
//        string sensorVersion,
//        string sensorConfigHash,
//        string observationPoint,
//        string? nativeRecordId = null,
//        DateTimeOffset? archiveTimestampUtc = null,
//        string actorRole = "admin");

//    NativeArchiveEntry? GetByRef(string rawRecordRef, string actorRole = "admin");

//    IReadOnlyList<NativeArchiveEntry> ReplayAll(string actorRole = "admin");

//    int PurgeExpired(DateTimeOffset nowUtc, string actorRole = "admin");
//}
namespace Anids.CanonicalEvents.Layer1;

public enum ArchiveOperation
{
    Append,
    Read,
    Replay,
    Purge
}

public sealed record RetentionPolicy(
    TimeSpan MaxRetentionAge
)
{
    public bool IsExpired(NativeArchiveEntry entry, DateTimeOffset nowUtc) =>
        (nowUtc.ToUniversalTime() - entry.ArchivedAtUtc.ToUniversalTime()) > MaxRetentionAge;
}

public interface IArchiveAccessPolicy
{
    bool IsAuthorized(ArchivePrincipal principal, ArchiveOperation operation);
}

public sealed class RoleBasedArchiveAccessPolicy : IArchiveAccessPolicy
{
    private static readonly Dictionary<ArchiveRole, HashSet<ArchiveOperation>> RolePermissions = new()
    {
        [ArchiveRole.Ingestor] = [ArchiveOperation.Append],
        [ArchiveRole.Analyst] = [ArchiveOperation.Read, ArchiveOperation.Replay],
        [ArchiveRole.Admin] = [ArchiveOperation.Append, ArchiveOperation.Read, ArchiveOperation.Replay, ArchiveOperation.Purge]
    };

    public bool IsAuthorized(ArchivePrincipal principal, ArchiveOperation operation) =>
        principal is not null &&
        RolePermissions.TryGetValue(principal.Role, out var perms) &&
        perms.Contains(operation);
}

/// <summary>Entry point to open an authenticated archive session; stores expose no direct unauthenticated operations.</summary>
public interface IArchiveStore
{
    IVerifiedNativeArchive OpenSession(ArchiveToken token);
}

public interface INativeArchive
{
    NativeArchiveEntry Append(
        string rawJson,
        string sensorId,
        string sensorEpoch,
        string sensorProduct,
        string sensorVersion,
        string sensorConfigHash,
        string observationPoint,
        string? nativeRecordId = null,
        DateTimeOffset? archiveTimestampUtc = null);

    NativeArchiveEntry? GetByRef(string rawRecordRef);

    IReadOnlyList<NativeArchiveEntry> ReplayAll();

    /// <summary>Streams archive records lazily without buffering the entire archive in memory.</summary>
    IEnumerable<NativeArchiveEntry> StreamAll() => ReplayAll();

    /// <summary>Removes the contiguous prefix of expired records (the chain is anchored so it stays verifiable).</summary>
    int PurgeExpired(DateTimeOffset nowUtc);

    /// <summary>Latest chain head, or null if nothing has been chained. Store it OUTSIDE the archive to detect tail truncation.</summary>
    ChainPoint? GetChainHead();

    /// <summary>Verifies content hashes and the hash chain. Pass a previously stored head to also detect tail truncation.</summary>
    ChainVerificationResult VerifyChain(ChainPoint? expectedHead = null);
}

/// <summary>Raised when archive chain or record integrity verification fails.</summary>
public sealed class ArchiveIntegrityException : Exception
{
    public string? BrokenAtRef { get; }

    public ArchiveIntegrityException(string message, string? brokenAtRef = null, Exception? innerException = null)
        : base(message, innerException)
    {
        BrokenAtRef = brokenAtRef;
    }
}

/// <summary>In-memory snapshot of archive records paired with preflight replay verification results.</summary>
public sealed record ArchiveReplaySnapshot(
    IReadOnlyList<NativeArchiveEntry> Entries,
    ReplayVerificationResult Verification);

/// <summary>Capability interface for archives supporting verified snapshot replay.</summary>
public interface IVerifiedNativeArchive : INativeArchive
{
    ArchiveReplaySnapshot ReplayVerifiedSnapshot(ChainPoint? expectedHead = null);

    IReadOnlyList<NativeArchiveEntry> ReplayAll(ChainPoint? expectedHead);
}

internal interface IArchiveEngine
{
    NativeArchiveEntry Append(
        string rawJson,
        string sensorId,
        string sensorEpoch,
        string sensorProduct,
        string sensorVersion,
        string sensorConfigHash,
        string observationPoint,
        string? nativeRecordId,
        DateTimeOffset? archiveTimestampUtc);

    NativeArchiveEntry? GetByRef(string rawRecordRef);

    IReadOnlyList<NativeArchiveEntry> ReplayAll(ChainPoint? expectedHead);

    IEnumerable<NativeArchiveEntry> StreamAll();

    ArchiveReplaySnapshot ReplayVerifiedSnapshot(ChainPoint? expectedHead);

    int PurgeExpired(DateTimeOffset nowUtc);

    ChainPoint? GetChainHead();

    ChainVerificationResult VerifyChain(ChainPoint? expectedHead);
}

internal sealed class AuthenticatedArchiveSession : IVerifiedNativeArchive
{
    private readonly IArchiveEngine _engine;
    private readonly ArchiveToken _token;
    private readonly IArchiveAuthenticator _authenticator;
    private readonly IArchiveAccessPolicy _accessPolicy;

    public AuthenticatedArchiveSession(
        IArchiveEngine engine,
        ArchiveToken token,
        IArchiveAuthenticator authenticator,
        IArchiveAccessPolicy accessPolicy)
    {
        _engine = engine;
        _token = token;
        _authenticator = authenticator;
        _accessPolicy = accessPolicy;
    }

    public NativeArchiveEntry Append(
        string rawJson,
        string sensorId,
        string sensorEpoch,
        string sensorProduct,
        string sensorVersion,
        string sensorConfigHash,
        string observationPoint,
        string? nativeRecordId = null,
        DateTimeOffset? archiveTimestampUtc = null)
    {
        EnsureAuthorized(ArchiveOperation.Append);
        return _engine.Append(
            rawJson,
            sensorId,
            sensorEpoch,
            sensorProduct,
            sensorVersion,
            sensorConfigHash,
            observationPoint,
            nativeRecordId,
            archiveTimestampUtc);
    }

    public NativeArchiveEntry? GetByRef(string rawRecordRef)
    {
        EnsureAuthorized(ArchiveOperation.Read);
        return _engine.GetByRef(rawRecordRef);
    }

    public IReadOnlyList<NativeArchiveEntry> ReplayAll()
    {
        EnsureAuthorized(ArchiveOperation.Replay);
        return _engine.ReplayAll(expectedHead: null);
    }

    public IReadOnlyList<NativeArchiveEntry> ReplayAll(ChainPoint? expectedHead)
    {
        EnsureAuthorized(ArchiveOperation.Replay);
        return _engine.ReplayAll(expectedHead);
    }

    public IEnumerable<NativeArchiveEntry> StreamAll()
    {
        EnsureAuthorized(ArchiveOperation.Replay);
        return _engine.StreamAll();
    }

    public ArchiveReplaySnapshot ReplayVerifiedSnapshot(ChainPoint? expectedHead = null)
    {
        EnsureAuthorized(ArchiveOperation.Replay);
        return _engine.ReplayVerifiedSnapshot(expectedHead);
    }

    public int PurgeExpired(DateTimeOffset nowUtc)
    {
        EnsureAuthorized(ArchiveOperation.Purge);
        return _engine.PurgeExpired(nowUtc);
    }

    public ChainPoint? GetChainHead()
    {
        EnsureAuthorized(ArchiveOperation.Read);
        return _engine.GetChainHead();
    }

    public ChainVerificationResult VerifyChain(ChainPoint? expectedHead = null)
    {
        EnsureAuthorized(ArchiveOperation.Read);
        return _engine.VerifyChain(expectedHead);
    }

    private void EnsureAuthorized(ArchiveOperation operation)
    {
        var principal = _authenticator.Authenticate(_token);
        if (!_accessPolicy.IsAuthorized(principal, operation))
        {
            throw new UnauthorizedAccessException(
                $"Actor '{principal.ActorId}' with role '{principal.Role}' is not authorized for archive operation '{operation}'.");
        }
    }
}