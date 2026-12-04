using System.Text.Json.Serialization;

namespace SampleShop.OrderService.Orders;

public sealed record CreateOrderRequest
{
    [JsonPropertyName("customerId")]
    public string? CustomerId { get; init; }

    [JsonPropertyName("items")]
    public IReadOnlyList<CreateOrderLine>? Items { get; init; }

    [JsonPropertyName("couponCode")]
    public string? CouponCode { get; init; }

    [JsonPropertyName("currency")]
    public string? Currency { get; init; }
}

public sealed record CreateOrderLine
{
    [JsonPropertyName("sku")]
    public string? Sku { get; init; }

    [JsonPropertyName("quantity")]
    public int Quantity { get; init; }
}

public sealed record CreateOrderResponse(
    [property: JsonPropertyName("orderId")] string OrderId,
    [property: JsonPropertyName("totalAmount")] decimal TotalAmount,
    [property: JsonPropertyName("currency")] string Currency);
