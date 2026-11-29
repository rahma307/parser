using System.Globalization;
using Anids.CanonicalEvents.Layer1;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ArchiveRawRecordRefTests
{
    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-m5-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp" })
            if (File.Exists(p)) File.Delete(p);
    }

    [Theory]
    [InlineData("ar-SA")]
    [InlineData("th-TH")]
    [InlineData("de-DE")]
    public void Append_FormatsRawRecordRef_UsingInvariantGregorianCalendar(string cultureName)
    {
        var originalCulture = CultureInfo.CurrentCulture;
        var originalUiCulture = CultureInfo.CurrentUICulture;
        var path = TempPath();
        var timestamp = new DateTimeOffset(2026, 11, 30, 12, 34, 56, TimeSpan.Zero);

        try
        {
            var culture = CultureInfo.GetCultureInfo(cultureName);
            CultureInfo.CurrentCulture = culture;
            CultureInfo.CurrentUICulture = culture;

            using var auth = new TestArchiveAuthContext();
            var mem = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);

            var memEntry = mem.Append("""{"a":1}""", "zeek-01", "b1", "zeek", "6.0", "sha256:1", "span-a", archiveTimestampUtc: timestamp);
            var fileEntry = file.Append("""{"a":1}""", "zeek-01", "b1", "zeek", "6.0", "sha256:1", "span-a", archiveTimestampUtc: timestamp);

            Assert.Equal("archive://zeek-01/2026/11/30/record-000001", memEntry.RawRecordRef);
            Assert.Equal("archive://zeek-01/2026/11/30/record-000001", fileEntry.RawRecordRef);
            Assert.True(mem.VerifyChain().IsValid);
            Assert.True(file.VerifyChain().IsValid);
        }
        finally
        {
            CultureInfo.CurrentCulture = originalCulture;
            CultureInfo.CurrentUICulture = originalUiCulture;
            Cleanup(path);
        }
    }

    [Fact]
    public void Append_EscapesSpecialCharactersInSensorId_AndRoundTripsCleanly()
    {
        var path = TempPath();
        var timestamp = new DateTimeOffset(2026, 11, 30, 8, 0, 0, TimeSpan.Zero);
        const string trickySensorId = "edge/dmz 1?x=1#frag%20";

        try
        {
            using var auth = new TestArchiveAuthContext();
            var mem = auth.OpenSession(TestArchiveAuthContext.CreateMemoryStore(auth.Authenticator), ArchiveRole.Admin);
            var file = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);

            var memEntry = mem.Append("""{"k":"v"}""", trickySensorId, "b1", "suricata", "7.0", "sha256:1", "span-a", archiveTimestampUtc: timestamp);
            var fileEntry = file.Append("""{"k":"v"}""", trickySensorId, "b1", "suricata", "7.0", "sha256:1", "span-a", archiveTimestampUtc: timestamp);

            var expectedRef = $"archive://{Uri.EscapeDataString(trickySensorId)}/2026/11/30/record-000001";
            Assert.Equal(expectedRef, memEntry.RawRecordRef);
            Assert.Equal(expectedRef, fileEntry.RawRecordRef);
            Assert.Equal(trickySensorId, memEntry.SensorId);
            Assert.Equal(trickySensorId, fileEntry.SensorId);

            Assert.Equal(memEntry.RawRecordHash, mem.GetByRef(expectedRef)!.RawRecordHash);
            Assert.Equal(fileEntry.RawRecordHash, file.GetByRef(expectedRef)!.RawRecordHash);

            var reopened = auth.OpenSession(TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator), ArchiveRole.Admin);
            Assert.True(reopened.VerifyChain().IsValid);
            Assert.Equal(fileEntry.RawRecordHash, reopened.GetByRef(expectedRef)!.RawRecordHash);
        }
        finally
        {
            Cleanup(path);
        }
    }
}
