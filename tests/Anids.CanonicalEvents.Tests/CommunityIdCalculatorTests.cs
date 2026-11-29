using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using Anids.CanonicalEvents.Correlation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class CommunityIdCalculatorTests
{
    [Fact]
    public void Tcp_MatchesOfficialCommunityIdV1TestVector_InBothDirections()
    {
        // Official Corelight Community ID v1 TCP test vector:
        // 128.232.110.120:34855 <-> 66.35.250.204:80 (TCP, seed=0) => "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
        const string expected = "1:LQU9qZlK+B5F3KDmev6m5PMibrg=";

        var forward = CommunityIdCalculator.Compute("128.232.110.120", 34855, "66.35.250.204", 80, "tcp", seed: 0);
        var reverse = CommunityIdCalculator.Compute("66.35.250.204", 80, "128.232.110.120", 34855, "TCP", seed: 0);
        var numericProto = CommunityIdCalculator.Compute("128.232.110.120", 34855, "66.35.250.204", 80, "6", seed: 0);

        Assert.Equal(expected, forward);
        Assert.Equal(expected, reverse);
        Assert.Equal(expected, numericProto);
    }

    [Fact]
    public void PortlessProtocols_OmitTrailingPortBytes_AndAreDirectionIndependent()
    {
        // GRE (protocol 47): Community ID v1 spec omits the 4 trailing port bytes completely.
        // Expected byte layout: seed(2) || ipA(4) || ipB(4) || proto(47) || pad(0)
        var ip1 = IPAddress.Parse("172.16.0.1").GetAddressBytes();
        var ip2 = IPAddress.Parse("172.16.0.2").GetAddressBytes();
        var expectedBytes = new byte[2 + 4 + 4 + 2];
        BinaryPrimitives.WriteUInt16BigEndian(expectedBytes.AsSpan(0, 2), 0);
        ip1.CopyTo(expectedBytes, 2);
        ip2.CopyTo(expectedBytes, 6);
        expectedBytes[10] = 47;
        expectedBytes[11] = 0;
        var expectedHash = $"1:{Convert.ToBase64String(SHA1.HashData(expectedBytes))}";

        var byNameForward = CommunityIdCalculator.Compute("172.16.0.2", null, "172.16.0.1", null, "gre", seed: 0);
        var byNameReverse = CommunityIdCalculator.Compute("172.16.0.1", null, "172.16.0.2", null, "GRE", seed: 0);
        var byNumber = CommunityIdCalculator.Compute("172.16.0.2", null, "172.16.0.1", null, "47", seed: 0);

        Assert.Equal(expectedHash, byNameForward);
        Assert.Equal(expectedHash, byNameReverse);
        Assert.Equal(expectedHash, byNumber);
    }

    [Fact]
    public void IcmpV4_TwoWayEchoRequestAndReply_ProduceIdenticalCommunityId()
    {
        // ICMP Echo Request (type 8, code 0) from A->B and Echo Reply (type 0, code 0) from B->A
        // must map to the exact same Community ID via equivalent type pairing (8 <-> 0).
        var echoRequest = CommunityIdCalculator.Compute("192.168.1.5", 8, "8.8.8.8", 0, "icmp", seed: 0);
        var echoReply = CommunityIdCalculator.Compute("8.8.8.8", 0, "192.168.1.5", 0, "icmp", seed: 0);

        Assert.NotNull(echoRequest);
        Assert.Equal(echoRequest, echoReply);

        // Verify different ICMP two-way pairs (e.g., Timestamp 13 <-> 14) also match symmetrically.
        var tsReq = CommunityIdCalculator.Compute("192.168.1.5", 13, "8.8.8.8", 0, "icmp", seed: 0);
        var tsRep = CommunityIdCalculator.Compute("8.8.8.8", 14, "192.168.1.5", 0, "icmp", seed: 0);
        Assert.NotNull(tsReq);
        Assert.Equal(tsReq, tsRep);
        Assert.NotEqual(echoRequest, tsReq);
    }

    [Fact]
    public void IcmpV4_OneWayMessage_PreservesDirectionAndIncludesTypeAndCode()
    {
        // ICMP Destination Unreachable (type 3, code 1) is one-way: endpoints must NOT be swapped.
        var aToB = CommunityIdCalculator.Compute("192.168.1.5", 3, "8.8.8.8", 1, "icmp", seed: 0);
        var bToA = CommunityIdCalculator.Compute("8.8.8.8", 3, "192.168.1.5", 1, "icmp", seed: 0);
        var differentCode = CommunityIdCalculator.Compute("192.168.1.5", 3, "8.8.8.8", 3, "icmp", seed: 0);

        Assert.NotNull(aToB);
        Assert.NotNull(bToA);
        Assert.NotEqual(aToB, bToA);
        Assert.NotEqual(aToB, differentCode);
    }

    [Fact]
    public void IcmpV6_SupportsSuricataSpellings_Ipv6IcmpAndIcmp6_AndPairsEchoAndNeighborDiscovery()
    {
        var reqIcmpv6 = CommunityIdCalculator.Compute("2001:db8::1", 128, "2001:db8::2", 0, "icmpv6", seed: 0);
        var repIpv6Icmp = CommunityIdCalculator.Compute("2001:db8::2", 129, "2001:db8::1", 0, "ipv6-icmp", seed: 0);
        var reqIcmp6 = CommunityIdCalculator.Compute("2001:db8::1", 128, "2001:db8::2", 0, "icmp6", seed: 0);
        var reqProtoNum = CommunityIdCalculator.Compute("2001:db8::1", 128, "2001:db8::2", 0, "58", seed: 0);

        Assert.NotNull(reqIcmpv6);
        Assert.Equal(reqIcmpv6, repIpv6Icmp);
        Assert.Equal(reqIcmpv6, reqIcmp6);
        Assert.Equal(reqIcmpv6, reqProtoNum);

        // Neighbor Solicitation (135) <-> Neighbor Advertisement (136)
        var ns = CommunityIdCalculator.Compute("fe80::1", 135, "fe80::2", 0, "IPv6-ICMP", seed: 0);
        var na = CommunityIdCalculator.Compute("fe80::2", 136, "fe80::1", 0, "ICMP6", seed: 0);
        Assert.NotNull(ns);
        Assert.Equal(ns, na);
    }

    [Fact]
    public void IcmpWithoutTypeAndCode_FallsBackToPortlessLayout()
    {
        var cid1 = CommunityIdCalculator.Compute("2001:db8::1", null, "2001:db8::2", null, "ipv6-icmp", seed: 0);
        var cid2 = CommunityIdCalculator.Compute("2001:db8::2", null, "2001:db8::1", null, "icmp6", seed: 0);
        var withType = CommunityIdCalculator.Compute("2001:db8::1", 128, "2001:db8::2", 0, "ipv6-icmp", seed: 0);

        Assert.NotNull(cid1);
        Assert.Equal(cid1, cid2);
        Assert.NotEqual(cid1, withType);
    }

    [Fact]
    public void InvalidInputsAndSeeds_AreHandledSafely()
    {
        // Missing ports for TCP/UDP/SCTP -> null
        Assert.Null(CommunityIdCalculator.Compute("192.0.2.1", null, "192.0.2.2", 80, "tcp"));
        Assert.Null(CommunityIdCalculator.Compute("192.0.2.1", 1234, "192.0.2.2", null, "udp"));
        Assert.Null(CommunityIdCalculator.Compute("192.0.2.1", 1234, "192.0.2.2", null, "sctp"));

        // Mismatched IPv4 / IPv6 families -> null
        Assert.Null(CommunityIdCalculator.Compute("192.0.2.1", 1234, "2001:db8::1", 80, "tcp"));

        // Out-of-range ICMP type/code (> 255) -> null
        Assert.Null(CommunityIdCalculator.Compute("192.0.2.1", 300, "192.0.2.2", 0, "icmp"));
        Assert.Null(CommunityIdCalculator.Compute("192.0.2.1", 8, "192.0.2.2", 300, "icmp"));

        // Unknown protocol -> null
        Assert.Null(CommunityIdCalculator.Compute("192.0.2.1", 1234, "192.0.2.2", 80, "bogus-proto"));

        // Different seed produces different Community ID
        var s0 = CommunityIdCalculator.Compute("128.232.110.120", 34855, "66.35.250.204", 80, "tcp", seed: 0);
        var s1 = CommunityIdCalculator.Compute("128.232.110.120", 34855, "66.35.250.204", 80, "tcp", seed: 1);
        Assert.NotEqual(s0, s1);
    }
}
