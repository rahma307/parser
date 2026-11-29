using System.Text.Json;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public interface ISensorAdapter
{
    bool CanHandle(NativeArchiveEntry entry);

    bool CanHandle(NativeArchiveEntry entry, JsonElement parsedRoot) => CanHandle(entry);

    CanonicalEvent Normalize(
        NativeArchiveEntry entry,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc);

    CanonicalEvent Normalize(
        NativeArchiveEntry entry,
        JsonElement parsedRoot,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc) =>
        Normalize(entry, producerId, producerEpoch, communityIdSeed, ingestTimeUtc);
}
