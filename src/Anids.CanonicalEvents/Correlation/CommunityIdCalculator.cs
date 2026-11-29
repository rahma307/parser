using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;

namespace Anids.CanonicalEvents.Correlation;

public static class CommunityIdCalculator
{
    private static readonly Dictionary<string, byte> ProtocolNumbers = new(StringComparer.OrdinalIgnoreCase)
    {
        ["icmp"] = 1,
        ["tcp"] = 6,
        ["udp"] = 17,
        ["icmpv6"] = 58,
        ["sctp"] = 132
    };

    public static string? Compute(
        string? srcIp,
        int? srcPort,
        string? dstIp,
        int? dstPort,
        string? ipProtocol,
        ushort seed = 0)
    {
        if (string.IsNullOrWhiteSpace(srcIp) || string.IsNullOrWhiteSpace(dstIp) || string.IsNullOrWhiteSpace(ipProtocol))
            return null;

        if (!TryResolveProtocol(ipProtocol, out var protoNum))
            return null;

        if (!IPAddress.TryParse(srcIp, out var ipA) || !IPAddress.TryParse(dstIp, out var ipB))
            return null;

        if (ipA.AddressFamily != ipB.AddressFamily)
            return null;
        var requiresPorts = protoNum is 6 or 17 or 132; // TCP, UDP, SCTP
        if (requiresPorts && (!srcPort.HasValue || !dstPort.HasValue))
            return null;

        if ((srcPort.HasValue && (srcPort.Value < 0 || srcPort.Value > ushort.MaxValue)) ||
            (dstPort.HasValue && (dstPort.Value < 0 || dstPort.Value > ushort.MaxValue)))
            return null;

        var bytesA = ipA.GetAddressBytes();
        var bytesB = ipB.GetAddressBytes();
        var portA = (ushort)(srcPort ?? 0);
        var portB = (ushort)(dstPort ?? 0);

        if (CompareEndpoints(bytesA, portA, bytesB, portB) > 0)
        {
            (bytesA, bytesB) = (bytesB, bytesA);
            (portA, portB) = (portB, portA);
        }

        var buffer = new byte[2 + bytesA.Length + bytesB.Length + 6];
        var offset = 0;

        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), seed);
        offset += 2;

        bytesA.CopyTo(buffer, offset);
        offset += bytesA.Length;

        bytesB.CopyTo(buffer, offset);
        offset += bytesB.Length;

        buffer[offset++] = protoNum;
        buffer[offset++] = 0;

        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), portA);
        offset += 2;

        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), portB);

        var hash = SHA1.HashData(buffer);
        return $"1:{Convert.ToBase64String(hash)}";
    }

    private static bool TryResolveProtocol(string proto, out byte protoNum)
    {
        if (ProtocolNumbers.TryGetValue(proto.Trim(), out protoNum))
            return true;
        return byte.TryParse(proto.Trim(), out protoNum);
    }

    private static int CompareEndpoints(byte[] ipA, ushort portA, byte[] ipB, ushort portB)
    {
        for (var i = 0; i < ipA.Length; i++)
        {
            var cmp = ipA[i].CompareTo(ipB[i]);
            if (cmp != 0) return cmp;
        }
        return portA.CompareTo(portB);
    }
}
