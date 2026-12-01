using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using Anids.CanonicalEvents.Adapters;

namespace Anids.CanonicalEvents.Correlation;

public static class CommunityIdCalculator
{
    private const byte ProtoIcmp = 1;
    private const byte ProtoTcp = 6;
    private const byte ProtoUdp = 17;
    private const byte ProtoIcmpv6 = 58;
    private const byte ProtoSctp = 132;

    private static readonly Dictionary<string, byte> ProtocolNumbers = new(StringComparer.OrdinalIgnoreCase)
    {
        ["icmp"] = ProtoIcmp,
        ["tcp"] = ProtoTcp,
        ["udp"] = ProtoUdp,
        ["gre"] = 47,
        ["esp"] = 50,
        ["ah"] = 51,
        ["icmpv6"] = ProtoIcmpv6,
        ["ipv6-icmp"] = ProtoIcmpv6,
        ["icmp6"] = ProtoIcmpv6,
        ["ospf"] = 89,
        ["sctp"] = ProtoSctp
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

        if (!IpAddressNormalizer.TryNormalizeStrict(srcIp, out var normSrc) ||
            !IpAddressNormalizer.TryNormalizeStrict(dstIp, out var normDst) ||
            !IPAddress.TryParse(normSrc, out var ipA) ||
            !IPAddress.TryParse(normDst, out var ipB))
            return null;

        if (ipA.AddressFamily != ipB.AddressFamily)
            return null;

        var bytesA = ipA.GetAddressBytes();
        var bytesB = ipB.GetAddressBytes();

        bool includePorts;
        bool isOneWay = false;
        ushort portA = 0;
        ushort portB = 0;

        if (protoNum is ProtoTcp or ProtoUdp or ProtoSctp)
        {
            if (!srcPort.HasValue || !dstPort.HasValue)
                return null;

            if (srcPort.Value < 0 || srcPort.Value > ushort.MaxValue ||
                dstPort.Value < 0 || dstPort.Value > ushort.MaxValue)
                return null;

            includePorts = true;
            portA = (ushort)srcPort.Value;
            portB = (ushort)dstPort.Value;
        }
        else if (protoNum is ProtoIcmp or ProtoIcmpv6)
        {
            if (srcPort.HasValue)
            {
                if (srcPort.Value < 0 || srcPort.Value > byte.MaxValue)
                    return null;
                if (dstPort.HasValue && (dstPort.Value < 0 || dstPort.Value > byte.MaxValue))
                    return null;

                var icmpType = (byte)srcPort.Value;
                var icmpCode = (byte)(dstPort ?? 0);
                includePorts = true;

                if (TryGetIcmpEquivalentType(protoNum, icmpType, out var equivType))
                {
                    portA = icmpType;
                    portB = equivType;
                    isOneWay = false;
                }
                else
                {
                    portA = icmpType;
                    portB = icmpCode;
                    isOneWay = true;
                }
            }
            else
            {
                if (dstPort.HasValue)
                    return null;
                includePorts = false;
            }
        }
        else
        {
            // Portless IP protocols (e.g., GRE, ESP, AH, OSPF): omit trailing 4 port bytes per Community ID v1 spec.
            includePorts = false;
        }

        if (!isOneWay)
        {
            var cmp = includePorts
                ? CompareEndpoints(bytesA, portA, bytesB, portB)
                : CompareAddresses(bytesA, bytesB);

            if (cmp > 0)
            {
                (bytesA, bytesB) = (bytesB, bytesA);
                if (includePorts)
                    (portA, portB) = (portB, portA);
            }
        }

        var payloadLength = 2 + bytesA.Length + bytesB.Length + 2 + (includePorts ? 4 : 0);
        var buffer = new byte[payloadLength];
        var offset = 0;

        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), seed);
        offset += 2;

        bytesA.CopyTo(buffer, offset);
        offset += bytesA.Length;

        bytesB.CopyTo(buffer, offset);
        offset += bytesB.Length;

        buffer[offset++] = protoNum;
        buffer[offset++] = 0;

        if (includePorts)
        {
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), portA);
            offset += 2;

            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), portB);
        }

        var hash = SHA1.HashData(buffer);
        return $"1:{Convert.ToBase64String(hash)}";
    }

    private static bool TryResolveProtocol(string proto, out byte protoNum)
    {
        var trimmed = proto.Trim();
        if (ProtocolNumbers.TryGetValue(trimmed, out protoNum))
            return true;
        return byte.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out protoNum);
    }

    private static bool TryGetIcmpEquivalentType(byte protoNum, byte type, out byte equivalentType)
    {
        if (protoNum == ProtoIcmp)
        {
            switch (type)
            {
                case 8: equivalentType = 0; return true;   // Echo Request -> Reply
                case 0: equivalentType = 8; return true;   // Echo Reply -> Request
                case 9: equivalentType = 10; return true;  // Router Advertisement -> Solicitation
                case 10: equivalentType = 9; return true;  // Router Solicitation -> Advertisement
                case 13: equivalentType = 14; return true; // Timestamp Request -> Reply
                case 14: equivalentType = 13; return true; // Timestamp Reply -> Request
                case 15: equivalentType = 16; return true; // Info Request -> Reply
                case 16: equivalentType = 15; return true; // Info Reply -> Request
                case 17: equivalentType = 18; return true; // Mask Request -> Reply
                case 18: equivalentType = 17; return true; // Mask Reply -> Request
                default: equivalentType = 0; return false;
            }
        }

        // ICMPv6 (proto 58)
        switch (type)
        {
            case 128: equivalentType = 129; return true; // Echo Request -> Reply
            case 129: equivalentType = 128; return true; // Echo Reply -> Request
            case 130: equivalentType = 131; return true; // MLD Listener Query -> Report
            case 131: equivalentType = 130; return true; // MLD Listener Report -> Query
            case 133: equivalentType = 134; return true; // Router Solicitation -> Advertisement
            case 134: equivalentType = 133; return true; // Router Advertisement -> Solicitation
            case 135: equivalentType = 136; return true; // Neighbor Solicitation -> Advertisement
            case 136: equivalentType = 135; return true; // Neighbor Advertisement -> Solicitation
            case 139: equivalentType = 140; return true; // Node Info Query -> Response
            case 140: equivalentType = 139; return true; // Node Info Response -> Query
            case 144: equivalentType = 145; return true; // HAAD Request -> Reply
            case 145: equivalentType = 144; return true; // HAAD Reply -> Request
            default: equivalentType = 0; return false;
        }
    }

    private static int CompareAddresses(byte[] ipA, byte[] ipB)
    {
        for (var i = 0; i < ipA.Length; i++)
        {
            var cmp = ipA[i].CompareTo(ipB[i]);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static int CompareEndpoints(byte[] ipA, ushort portA, byte[] ipB, ushort portB)
    {
        var cmp = CompareAddresses(ipA, ipB);
        return cmp != 0 ? cmp : portA.CompareTo(portB);
    }
}
