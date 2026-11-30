//using System.Text.Json;

//namespace Anids.CanonicalEvents.Adapters;

//internal static class JsonHelper
//{
//    public static string? GetOptionalString(JsonElement root, string name) =>
//        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

//    public static int? GetOptionalInt(JsonElement root, string name) =>
//        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number ? el.GetInt32() : null;

//    public static long? GetOptionalLong(JsonElement root, string name) =>
//        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number ? el.GetInt64() : null;

//    public static double? GetOptionalDouble(JsonElement root, string name) =>
//        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number ? el.GetDouble() : null;

//    public static bool? GetOptionalBool(JsonElement root, string name) =>
//        root.TryGetProperty(name, out var el) && (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False)
//            ? el.GetBoolean()
//            : null;

//    /// <summary>
//    /// Parses either an ISO-8601 string timestamp or a numeric Unix epoch timestamp (seconds with fractional precision, e.g., Zeek JSON).
//    /// </summary>
//    public static DateTimeOffset? GetOptionalTimestampUtc(JsonElement root, string name)
//    {
//        if (!root.TryGetProperty(name, out var el))
//            return null;

//        if (el.ValueKind == JsonValueKind.String && el.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
//            return DateTimeOffset.Parse(s).ToUniversalTime();

//        if (el.ValueKind == JsonValueKind.Number && el.TryGetDouble(out var epochSeconds))
//        {
//            var ticks = (long)Math.Round(epochSeconds * TimeSpan.TicksPerSecond);
//            return DateTimeOffset.UnixEpoch.AddTicks(ticks);
//        }

//        return null;
//    }

//    public static DateTimeOffset GetRequiredTimestampUtc(JsonElement root, string name) =>
//        GetOptionalTimestampUtc(root, name)
//        ?? throw new FormatException($"Required timestamp property '{name}' is missing or invalid.");
//}


using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Anids.CanonicalEvents.Adapters;

internal static class JsonHelper
{
    private static readonly Regex ExplicitOffsetRegex = new(@"(?:[Zz]|[+-]\d{2}:?\d{2})$", RegexOptions.Compiled);

    public static string? GetOptionalString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    public static int? GetOptionalInt(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number ? el.GetInt32() : null;

    public static long? GetOptionalLong(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number ? el.GetInt64() : null;

    public static double? GetOptionalDouble(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number ? el.GetDouble() : null;

    public static bool? GetOptionalBool(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False)
            ? el.GetBoolean()
            : null;

    /// <summary>
    /// Parses either an ISO-8601 string timestamp with an explicit UTC/offset designator
    /// or a numeric Unix epoch timestamp (seconds with fractional precision, e.g., Zeek JSON).
    /// </summary>
    public static DateTimeOffset? GetOptionalTimestampUtc(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var el))
            return null;

        if (el.ValueKind == JsonValueKind.String && el.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
        {
            var trimmed = s.Trim();
            if (!ExplicitOffsetRegex.IsMatch(trimmed))
                throw new FormatException($"Timestamp property '{name}' ('{trimmed}') must include an explicit UTC ('Z') or timezone offset.");

            return DateTimeOffset.Parse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();
        }

        if (el.ValueKind == JsonValueKind.Number)
        {
            if (el.TryGetDecimal(out var epochSeconds))
            {
                var ticks = (long)decimal.Round(epochSeconds * TimeSpan.TicksPerSecond, 0, MidpointRounding.AwayFromZero);
                return DateTimeOffset.UnixEpoch.AddTicks(ticks);
            }

            if (el.TryGetDouble(out var fallbackSeconds) && double.IsFinite(fallbackSeconds))
            {
                var ticks = (long)Math.Round(fallbackSeconds * TimeSpan.TicksPerSecond);
                return DateTimeOffset.UnixEpoch.AddTicks(ticks);
            }
        }

        return null;
    }

    public static DateTimeOffset GetRequiredTimestampUtc(JsonElement root, string name) =>
        GetOptionalTimestampUtc(root, name)
        ?? throw new FormatException($"Required timestamp property '{name}' is missing or invalid.");
}