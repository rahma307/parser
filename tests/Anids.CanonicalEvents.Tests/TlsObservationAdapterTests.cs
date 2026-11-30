using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Validation;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class TlsObservationAdapterTests
{
    private static TlsObservationAdapter Adapter() => new();
    private static readonly DateTimeOffset ArchivedUtc = DateTimeOffset.Parse("2026-11-29T10:15:00Z");
    private static readonly DateTimeOffset IngestUtc = DateTimeOffset.Parse("2026-11-29T10:15:05Z");

    [Fact]
    public void NormalizesTlsVersionVocabulary_AcrossZeekAndSuricata()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var zeek13 = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z13","id.orig_h":"192.0.2.10","id.orig_p":50000,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv13","server_name":"example.org"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var zeek12 = archive.Append("""{"ts":1795946400.0,"uid":"Z12","id.orig_h":"192.0.2.10","id.orig_p":50001,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12","server_name":"example.org","ssl_history":"CsxknGIi"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var suri13 = archive.Append("""{"timestamp":"2026-11-29T10:00:00Z","flow_id":10,"event_type":"tls","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"example.org"}}""", "s1", "b1", "suricata", "8.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var suriSsl3 = archive.Append("""{"timestamp":"2026-11-29T10:00:00Z","flow_id":11,"event_type":"tls","src_ip":"192.0.2.10","src_port":50002,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"SSLv3","sni":"legacy.example"}}""", "s1", "b1", "suricata", "8.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);

        var evZ13 = adapter.Normalize(zeek13, "n", "e", 0, IngestUtc);
        var evZ12 = adapter.Normalize(zeek12, "n", "e", 0, IngestUtc);
        var evS13 = adapter.Normalize(suri13, "n", "e", 0, IngestUtc);
        var evSsl3 = adapter.Normalize(suriSsl3, "n", "e", 0, IngestUtc);

        Assert.Equal("TLS 1.3", Assert.IsType<TlsObservationPayload>(evZ13.Payload).Version);
        Assert.Equal("TLS 1.2", Assert.IsType<TlsObservationPayload>(evZ12.Payload).Version);
        Assert.Equal("TLS 1.3", Assert.IsType<TlsObservationPayload>(evS13.Payload).Version);
        Assert.Equal("SSL 3.0", Assert.IsType<TlsObservationPayload>(evSsl3.Payload).Version);
    }

    [Fact]
    public void Suricata_ReadsAlpnAsArrayOrString_WithoutMarkingNotObserved()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var arraySingle = archive.Append("""{"timestamp":"2026-11-29T10:00:00Z","flow_id":20,"event_type":"tls","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"a.example","alpn":["h2"]}}""", "s1", "b1", "suricata", "8.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var arrayMulti = archive.Append("""{"timestamp":"2026-11-29T10:00:00Z","flow_id":21,"event_type":"tls","src_ip":"192.0.2.10","src_port":50001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"b.example","alpn":["h2","http/1.1"]}}""", "s1", "b1", "suricata", "8.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var legacyString = archive.Append("""{"timestamp":"2026-11-29T10:00:00Z","flow_id":22,"event_type":"tls","src_ip":"192.0.2.10","src_port":50002,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"c.example","alpn":"h2"}}""", "s1", "b1", "suricata", "8.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);

        var evSingle = adapter.Normalize(arraySingle, "n", "e", 0, IngestUtc);
        var evMulti = adapter.Normalize(arrayMulti, "n", "e", 0, IngestUtc);
        var evString = adapter.Normalize(legacyString, "n", "e", 0, IngestUtc);

        Assert.Equal("h2", Assert.IsType<TlsObservationPayload>(evSingle.Payload).Alpn);
        Assert.DoesNotContain("alpn", evSingle.Quality.MissingReasons.Keys);

        Assert.Equal("h2,http/1.1", Assert.IsType<TlsObservationPayload>(evMulti.Payload).Alpn);
        Assert.Equal("h2", Assert.IsType<TlsObservationPayload>(evString.Payload).Alpn);
    }

    [Fact]
    public void EchDetection_SetsMissingSniReasonToEncryptedOrHidden_AcrossExtensionAndExplicitIndicators()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        // ECH detected via RFC 9460 extension code 65037 in client_extensions.
        var extEch = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"ZEch1","id.orig_h":"192.0.2.10","id.orig_p":50000,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv13","client_extensions":[0,23,65037]}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        // ECH detected via Suricata ech_outer_sni or string ech indicator.
        var suriEch = archive.Append("""{"timestamp":"2026-11-29T10:00:00Z","flow_id":30,"event_type":"tls","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","ech":"outer"}}""", "s1", "b1", "suricata", "8.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        // No ECH and no SNI -> not_observed.
        var plainNoSni = archive.Append("""{"timestamp":"2026-11-29T10:00:00Z","flow_id":31,"event_type":"tls","src_ip":"192.0.2.10","src_port":50001,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.2"}}""", "s1", "b1", "suricata", "8.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);

        var evExt = adapter.Normalize(extEch, "n", "e", 0, IngestUtc);
        var evSuri = adapter.Normalize(suriEch, "n", "e", 0, IngestUtc);
        var evPlain = adapter.Normalize(plainNoSni, "n", "e", 0, IngestUtc);

        ContractValidator.Validate(evExt);
        ContractValidator.Validate(evSuri);
        ContractValidator.Validate(evPlain);

        Assert.Equal(MissingReason.encrypted_or_hidden, evExt.Quality.MissingReasons["sni"]);
        Assert.Equal(MissingReason.encrypted_or_hidden, evSuri.Quality.MissingReasons["sni"]);
        Assert.Equal(MissingReason.not_observed, evPlain.Quality.MissingReasons["sni"]);
    }

    [Fact]
    public void Zeek_SupportsNextProtocolAndAlpn_WithNonEmptyPriorityAndMissingReason()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        var alpnOnly = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z1","id.orig_h":"192.0.2.10","id.orig_p":50000,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12","alpn":"h2"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var nextProtoOnly = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z2","id.orig_h":"192.0.2.10","id.orig_p":50001,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12","next_protocol":"http/1.1"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var bothValid = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z3","id.orig_h":"192.0.2.10","id.orig_p":50002,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12","next_protocol":"http/1.1","alpn":"h2"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var blankNextProtoValidAlpn = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z4","id.orig_h":"192.0.2.10","id.orig_p":50003,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12","next_protocol":"   ","alpn":"h2"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var nullNextProtoValidAlpn = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z5","id.orig_h":"192.0.2.10","id.orig_p":50004,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12","next_protocol":null,"alpn":"h2"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var neitherPresent = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z6","id.orig_h":"192.0.2.10","id.orig_p":50005,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12"}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);
        var bothEmpty = archive.Append("""{"_log_type":"ssl","ts":1795946400.0,"uid":"Z7","id.orig_h":"192.0.2.10","id.orig_p":50006,"id.resp_h":"198.51.100.20","id.resp_p":443,"version":"TLSv12","next_protocol":"","alpn":null}""", "z1", "b1", "zeek", "6.0", "h", "span-a", archiveTimestampUtc: ArchivedUtc);

        var evAlpn = adapter.Normalize(alpnOnly, "n", "e", 0, IngestUtc);
        var evNext = adapter.Normalize(nextProtoOnly, "n", "e", 0, IngestUtc);
        var evBoth = adapter.Normalize(bothValid, "n", "e", 0, IngestUtc);
        var evBlankNext = adapter.Normalize(blankNextProtoValidAlpn, "n", "e", 0, IngestUtc);
        var evNullNext = adapter.Normalize(nullNextProtoValidAlpn, "n", "e", 0, IngestUtc);
        var evNeither = adapter.Normalize(neitherPresent, "n", "e", 0, IngestUtc);
        var evBothEmpty = adapter.Normalize(bothEmpty, "n", "e", 0, IngestUtc);

        Assert.Equal("h2", Assert.IsType<TlsObservationPayload>(evAlpn.Payload).Alpn);
        Assert.DoesNotContain("alpn", evAlpn.Quality.MissingReasons.Keys);

        Assert.Equal("http/1.1", Assert.IsType<TlsObservationPayload>(evNext.Payload).Alpn);
        Assert.DoesNotContain("alpn", evNext.Quality.MissingReasons.Keys);

        // Priority: Zeek's native next_protocol takes precedence over alpn when both are non-empty.
        Assert.Equal("http/1.1", Assert.IsType<TlsObservationPayload>(evBoth.Payload).Alpn);

        // Blank/null next_protocol must fall back to valid alpn without overwriting it.
        Assert.Equal("h2", Assert.IsType<TlsObservationPayload>(evBlankNext.Payload).Alpn);
        Assert.Equal("h2", Assert.IsType<TlsObservationPayload>(evNullNext.Payload).Alpn);

        // Missing or empty/null produces null Alpn with MissingReason.not_observed.
        Assert.Null(Assert.IsType<TlsObservationPayload>(evNeither.Payload).Alpn);
        Assert.Equal(MissingReason.not_observed, evNeither.Quality.MissingReasons["alpn"]);
        Assert.Null(Assert.IsType<TlsObservationPayload>(evBothEmpty.Payload).Alpn);
        Assert.Equal(MissingReason.not_observed, evBothEmpty.Quality.MissingReasons["alpn"]);
    }

    [Fact]
    public void RealZeekSslLogRecord_PropagatesNextProtocolToCanonicalAndAllExporters()
    {
        using var auth = new TestArchiveAuthContext();
        var archive = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
        var adapter = Adapter();

        // Exact line 3 from CICIDS2017 ssl.log (plain untagged Zeek JSON with next_protocol="http/1.1").
        const string realZeekSsl =
            """{"ts":1499169302.415842,"uid":"CspbpX1otOMRd82Fe8","id.orig_h":"192.168.10.5","id.orig_p":49209,"id.resp_h":"52.84.145.75","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","curve":"secp256r1","server_name":"normandy-cloudfront.cdn.mozilla.net","resumed":false,"next_protocol":"http/1.1","established":true,"ssl_history":"CsxuknGIti"}""";

        var entry = archive.Append(realZeekSsl, "zeek-cicids", "b1", "zeek", "6.0", "sha256:cfg", "cicids-tap", archiveTimestampUtc: ArchivedUtc);
        Assert.True(adapter.CanHandle(entry));

        var ev = adapter.Normalize(entry, "norm-1", "epoch-1", 0, IngestUtc);
        ContractValidator.Validate(ev);

        var tls = Assert.IsType<TlsObservationPayload>(ev.Payload);
        Assert.Equal("TLS 1.2", tls.Version);
        Assert.Equal("normandy-cloudfront.cdn.mozilla.net", tls.Sni);
        Assert.Equal("http/1.1", tls.Alpn);
        Assert.DoesNotContain("alpn", ev.Quality.MissingReasons.Keys);

        // Verify propagation through all 3 exporters.
        var ecs = EcsMapper.ToEcsDocument(ev);
        Assert.Equal("http/1.1", ((Dictionary<string, object?>)ecs["tls"]!)["next_protocol"]);

        var ocsf = OcsfMapper.ToOcsfRecord(ev);
        var ocsfUnmappedTls = (Dictionary<string, object?>)((Dictionary<string, object?>)ocsf["unmapped"]!)["tls"]!;
        Assert.Equal("http/1.1", ocsfUnmappedTls["alpn"]);

        var otel = OpenTelemetryMapper.ToOtelLogRecord(ev);
        var otelBody = (JsonElement)otel["Body"]!;
        Assert.Equal("http/1.1", otelBody.GetProperty("alpn").GetString());
    }
}
