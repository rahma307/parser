using System.Text;
using System.Text.Json;

namespace Anids.CanonicalEvents.Layer1;

/// <summary>
/// Raised when a JSON object contains duplicate property names (after decoding Unicode escape sequences),
/// indicating an RFC 8259 Section 4 interoperability hazard or parser-differential smuggling attempt.
/// </summary>
public sealed class DuplicateJsonPropertyException : FormatException
{
    public string PropertyName { get; }

    public DuplicateJsonPropertyException(string propertyName)
        : base($"JSON object contains duplicate property name '{propertyName}' (parser-differential smuggling hazard).")
    {
        PropertyName = propertyName;
    }
}

/// <summary>
/// Strict RFC 8259 JSON parser enforcing bounded nesting depth, disallowing comments/trailing commas,
/// and rejecting duplicate object keys after full Unicode escape decoding (e.g. "a" == "\u0061").
/// </summary>
public static class StrictJsonPayloadParser
{
    public const int DefaultMaxDepth = 32;

    public static JsonDocument Parse(string rawJson, int maxDepth = DefaultMaxDepth)
    {
        if (string.IsNullOrWhiteSpace(rawJson))
            throw new JsonException("Raw JSON payload cannot be empty or whitespace.");

        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxDepth, 0);

        var utf8Bytes = Encoding.UTF8.GetBytes(rawJson);
        var readerOptions = new JsonReaderOptions
        {
            MaxDepth = maxDepth,
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false
        };

        var reader = new Utf8JsonReader(utf8Bytes, isFinalBlock: true, state: new JsonReaderState(readerOptions));
        var objectKeyScopes = new Stack<HashSet<string>>();

        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    objectKeyScopes.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;

                case JsonTokenType.EndObject:
                    objectKeyScopes.Pop();
                    break;

                case JsonTokenType.PropertyName:
                    // GetString() decodes \uXXXX and escaped characters so "\u0061" collides with "a".
                    var decodedName = reader.GetString()
                        ?? throw new JsonException("JSON property name decoded to null.");
                    if (!objectKeyScopes.Peek().Add(decodedName))
                        throw new DuplicateJsonPropertyException(decodedName);
                    break;
            }
        }

        return JsonDocument.Parse(utf8Bytes, new JsonDocumentOptions
        {
            MaxDepth = maxDepth,
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false
        });
    }
}
