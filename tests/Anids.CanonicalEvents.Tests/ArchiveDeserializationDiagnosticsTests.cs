using System.Text;
using System.Text.Json;
using Anids.CanonicalEvents.Layer1;
using Xunit;

namespace Anids.CanonicalEvents.Tests;

public sealed class ArchiveDeserializationDiagnosticsTests
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static string TempPath() => Path.Combine(Path.GetTempPath(), $"anids-l11-{Guid.NewGuid():N}.ndjson");

    private static void Cleanup(string path)
    {
        foreach (var p in new[] { path, path + ".anchor", path + ".tmp", path + ".anchor.tmp", path + ".purge-journal" })
            if (File.Exists(p)) File.Delete(p);
    }

    [Theory]
    [InlineData("null", "Archive line 2 deserialized to null.")]
    [InlineData("{}", "Archive line 2 is missing required fields.")]
    [InlineData("{not-json}", "Archive line 2 is invalid JSON:")]
    public void NonEmptyInvalidOrNullLine_IsExplicitlyReportedWithLineNumber_NeverSilentlySkipped(
        string badLine,
        string expectedDiagnostic)
    {
        var path = TempPath();
        try
        {
            using var auth = new TestArchiveAuthContext();
            var store = TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator);
            var admin = auth.OpenSession(store, ArchiveRole.Admin);

            admin.Append("""{"a":1}""", "s1", "b1", "zeek", "6.0", "sha256:1", "span-a");
            File.AppendAllText(path, badLine + Environment.NewLine, Utf8NoBom);

            // 1. VerifyChain must fail with the exact line-numbered diagnostic.
            var verify = admin.VerifyChain();
            Assert.False(verify.IsValid);
            Assert.Contains(expectedDiagnostic, verify.Error, StringComparison.Ordinal);

            // 2. ReplayAll must throw JsonException with the line-numbered diagnostic.
            var replayEx = Assert.Throws<JsonException>(() => admin.ReplayAll());
            Assert.Contains(expectedDiagnostic, replayEx.Message, StringComparison.Ordinal);

            // 3. StreamAll must throw JsonException with the line-numbered diagnostic.
            var streamEx = Assert.Throws<JsonException>(() => admin.StreamAll().ToList());
            Assert.Contains(expectedDiagnostic, streamEx.Message, StringComparison.Ordinal);

            // 4. Reopening (RecoverState) must also reject the bad line with the line-numbered diagnostic.
            var recoverEx = Assert.Throws<JsonException>(() => TestArchiveAuthContext.CreateFileStore(path, auth.Authenticator));
            Assert.Contains(expectedDiagnostic, recoverEx.Message, StringComparison.Ordinal);
        }
        finally { Cleanup(path); }
    }
}
