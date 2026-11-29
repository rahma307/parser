using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Layer1;

namespace Anids.CanonicalEvents.Adapters;

public interface ISensorAdapter
{
    bool CanHandle(NativeArchiveEntry entry);

    CanonicalEvent Normalize(
        NativeArchiveEntry entry,
        string producerId,
        string producerEpoch,
        ushort communityIdSeed,
        DateTimeOffset ingestTimeUtc);
}
