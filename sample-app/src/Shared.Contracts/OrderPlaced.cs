using System.Text.Json.Serialization;

namespace SampleShop.Contracts;

/// <summary>
/// OrderPlaced v1: published by OrderService to the <c>orders</c> queue, consumed by FulfilmentWorker.
/// Must stay in sync with <c>ORDER_PLACED_V1_SCHEMA</c> in
/// <c>src/incident_to_fix/analyzers/deadletter.py</c> (guarded by contracts/order-placed.v1.sample.json).
/// </summary>
public sealed record OrderPlaced
{
    public const string MessageType = "OrderPlaced";
    public const string ContractVersion = "1";

    [JsonPropertyName("orderId")]
    public required string OrderId { get; init; }

    [JsonPropertyName("customerId")]
    public required string CustomerId { get; init; }

    [JsonPropertyName("items")]
    public required IReadOnlyList<OrderLine> Items { get; init; }

    /// <summary>Optional; serialised as <c>null</c> when absent.</summary>
    [JsonPropertyName("couponCode")]
    public string? CouponCode { get; init; }

    [JsonPropertyName("totalAmount")]
    public required decimal TotalAmount { get; init; }

    /// <summary>ISO 4217 code, three upper-case letters.</summary>
    [JsonPropertyName("currency")]
    public required string Currency { get; init; }

    [JsonPropertyName("placedAt")]
    public required DateTimeOffset PlacedAt { get; init; }
}

public sealed record OrderLine
{
    [JsonPropertyName("sku")]
    public required string Sku { get; init; }

    [JsonPropertyName("quantity")]
    public required int Quantity { get; init; }
}
