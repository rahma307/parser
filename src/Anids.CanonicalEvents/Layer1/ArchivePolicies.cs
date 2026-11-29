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
    bool IsAuthorized(string actorRole, ArchiveOperation operation);
}

public sealed class RoleBasedArchiveAccessPolicy : IArchiveAccessPolicy
{
    private static readonly Dictionary<string, HashSet<ArchiveOperation>> RolePermissions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ingestor"] = [ArchiveOperation.Append],
        ["analyst"] = [ArchiveOperation.Read, ArchiveOperation.Replay],
        ["admin"] = [ArchiveOperation.Append, ArchiveOperation.Read, ArchiveOperation.Replay, ArchiveOperation.Purge]
    };

    public bool IsAuthorized(string actorRole, ArchiveOperation operation) =>
        RolePermissions.TryGetValue(actorRole, out var perms) && perms.Contains(operation);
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
        DateTimeOffset? archiveTimestampUtc = null,
        string actorRole = "admin");

    NativeArchiveEntry? GetByRef(string rawRecordRef, string actorRole = "admin");

    IReadOnlyList<NativeArchiveEntry> ReplayAll(string actorRole = "admin");

    /// <summary>Removes the contiguous prefix of expired records (the chain is anchored so it stays verifiable).</summary>
    int PurgeExpired(DateTimeOffset nowUtc, string actorRole = "admin");

    /// <summary>Latest chain head, or null if nothing has been chained. Store it OUTSIDE the archive to detect tail truncation.</summary>
    ChainPoint? GetChainHead(string actorRole = "admin");

    /// <summary>Verifies content hashes and the hash chain. Pass a previously stored head to also detect tail truncation.</summary>
    ChainVerificationResult VerifyChain(string actorRole = "admin", ChainPoint? expectedHead = null);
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

/// <summary>Capability interface for archives supporting verified snapshot replay without modifying <see cref="INativeArchive"/>.</summary>
public interface IVerifiedNativeArchive : INativeArchive
{
    ArchiveReplaySnapshot ReplayVerifiedSnapshot(string actorRole = "admin", ChainPoint? expectedHead = null);

    IReadOnlyList<NativeArchiveEntry> ReplayAll(string actorRole, ChainPoint? expectedHead);
}