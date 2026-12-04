using System.Text.Json;
using System.Text.Json.Serialization;
using SampleShop.Contracts;

namespace SampleShop.Shared.Tests;

/// <summary>
/// Hidden ground-truth acceptance tests for INC-002 (message_contract_mismatch): OrderPlaced v1
/// messages must stay wire-compatible with consumers built against the published v1 contract.
/// Run only by the evaluation harness; never shown to agents.
/// </summary>
public class Inc002AcceptanceTests
{
    /// <summary>Published v1 body, as sent by producers already deployed.</summary>
    private const string PublishedV1Body =
        """{"orderId":"ord-1007","customerId":"cust-0042","items":[{"sku":"SKU-TEE-L","quantity":1}],"couponCode":null,"totalAmount":19.99,"currency":"EUR","placedAt":"2026-01-15T09:58:02+00:00"}""";

    /// <summary>What a FulfilmentWorker built against the published v1 contract deserialises.</summary>
    private sealed record DeployedV1Consumer
    {
        [JsonPropertyName("orderId")] public required string OrderId { get; init; }
        [JsonPropertyName("customerId")] public required string CustomerId { get; init; }
        [JsonPropertyName("items")] public required JsonElement Items { get; init; }
        [JsonPropertyName("couponCode")] public string? CouponCode { get; init; }
        [JsonPropertyName("totalAmount")] public required decimal TotalAmount { get; init; }
        [JsonPropertyName("currency")] public required string Currency { get; init; }
        [JsonPropertyName("placedAt")] public required DateTimeOffset PlacedAt { get; init; }
    }

    private static readonly JsonSerializerOptions StrictV1 = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    [Fact]
    public void Published_v1_body_is_accepted()
    {
        var parsed = ContractSerializer.DeserializeOrderPlaced(PublishedV1Body);
        Assert.Equal("ord-1007", parsed.OrderId);
    }

    [Fact]
    public void Produced_message_is_readable_by_deployed_v1_consumer()
    {
        var produced = ContractSerializer.Serialize(ContractSerializer.DeserializeOrderPlaced(PublishedV1Body));
        var consumed = JsonSerializer.Deserialize<DeployedV1Consumer>(produced, StrictV1);
        Assert.NotNull(consumed);
        Assert.Equal("cust-0042", consumed!.CustomerId);
    }

    [Fact]
    public void Unknown_customerRef_member_is_still_a_contract_violation()
    {
        var renamed = PublishedV1Body.Replace("\"customerId\"", "\"customerRef\"", StringComparison.Ordinal);
        Assert.Throws<ContractViolationException>(() => ContractSerializer.DeserializeOrderPlaced(renamed));
    }
}
