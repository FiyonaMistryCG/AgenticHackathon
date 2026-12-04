using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SampleShop.Contracts;

/// <summary>
/// Strict JSON (de)serialisation for message contracts: unknown members and missing
/// required members both fail, mirroring <c>additionalProperties: false</c> + <c>required</c>.
/// </summary>
public static partial class ContractSerializer
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        NumberHandling = JsonNumberHandling.Strict,
        WriteIndented = false,
    };

    public static string Serialize(OrderPlaced message) => JsonSerializer.Serialize(message, Options);

    /// <summary>Deserialises and validates; throws <see cref="ContractViolationException"/> on any violation.</summary>
    public static OrderPlaced DeserializeOrderPlaced(string json)
    {
        OrderPlaced? message;
        try
        {
            message = JsonSerializer.Deserialize<OrderPlaced>(json, Options);
        }
        catch (JsonException ex)
        {
            throw new ContractViolationException($"OrderPlaced v1 deserialisation failed: {ex.Message}", ex);
        }

        if (message is null)
        {
            throw new ContractViolationException("OrderPlaced v1 deserialisation failed: body is null");
        }

        var errors = Validate(message);
        if (errors.Count > 0)
        {
            throw new ContractViolationException("OrderPlaced v1 validation failed: " + string.Join("; ", errors));
        }

        return message;
    }

    /// <summary>Value-level rules from the v1 schema (minLength, minItems, minimum, currency pattern).</summary>
    public static IReadOnlyList<string> Validate(OrderPlaced message)
    {
        var errors = new List<string>();
        if (string.IsNullOrEmpty(message.OrderId)) errors.Add("/orderId must be non-empty");
        if (string.IsNullOrEmpty(message.CustomerId)) errors.Add("/customerId must be non-empty");
        if (message.Items is null || message.Items.Count == 0) errors.Add("/items must contain at least one line");
        else
        {
            for (var i = 0; i < message.Items.Count; i++)
            {
                var line = message.Items[i];
                if (string.IsNullOrEmpty(line.Sku)) errors.Add($"/items/{i}/sku must be non-empty");
                if (line.Quantity < 1) errors.Add($"/items/{i}/quantity must be >= 1");
            }
        }

        if (message.TotalAmount < 0) errors.Add("/totalAmount must be >= 0");
        if (message.Currency is null || !CurrencyPattern().IsMatch(message.Currency)) errors.Add("/currency must match ^[A-Z]{3}$");
        return errors;
    }

    [GeneratedRegex("^[A-Z]{3}$")]
    private static partial Regex CurrencyPattern();
}

public sealed class ContractViolationException : Exception
{
    public ContractViolationException(string message, Exception? inner = null) : base(message, inner) { }
}
