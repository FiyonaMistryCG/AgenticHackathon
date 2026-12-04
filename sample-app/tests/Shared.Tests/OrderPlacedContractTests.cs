using System.Text.Json.Nodes;
using SampleShop.Contracts;

namespace SampleShop.Shared.Tests;

public class OrderPlacedContractTests
{
    private static readonly string GoldenPath = Path.Combine(AppContext.BaseDirectory, "contracts", "order-placed.v1.sample.json");

    private static OrderPlaced Sample() => new()
    {
        OrderId = "ord-000001",
        CustomerId = "cust-0001",
        Items = [new OrderLine { Sku = "SKU-MUG-RED", Quantity = 2 }],
        CouponCode = "WELCOME10",
        TotalAmount = 22.50m,
        Currency = "EUR",
        PlacedAt = new DateTimeOffset(2026, 1, 15, 9, 58, 2, TimeSpan.Zero),
    };

    [Fact]
    public void Serialised_message_matches_golden_v1_sample()
    {
        var actual = JsonNode.Parse(ContractSerializer.Serialize(Sample()));
        var golden = JsonNode.Parse(File.ReadAllText(GoldenPath));
        Assert.True(JsonNode.DeepEquals(golden, actual), $"expected {golden?.ToJsonString()} got {actual?.ToJsonString()}");
    }

    [Fact]
    public void Golden_sample_round_trips()
    {
        var parsed = ContractSerializer.DeserializeOrderPlaced(File.ReadAllText(GoldenPath));
        Assert.Equal(Sample().OrderId, parsed.OrderId);
        Assert.Equal(Sample().TotalAmount, parsed.TotalAmount);
        Assert.Equal(Sample().Items, parsed.Items);
    }

    [Fact]
    public void Null_coupon_is_serialised_as_null()
    {
        var json = JsonNode.Parse(ContractSerializer.Serialize(Sample() with { CouponCode = null }))!.AsObject();
        Assert.True(json.ContainsKey("couponCode"));
        Assert.Null(json["couponCode"]);
    }

    [Fact]
    public void Renamed_required_field_is_a_contract_violation()
    {
        var body = File.ReadAllText(GoldenPath).Replace("\"customerId\"", "\"customerRef\"", StringComparison.Ordinal);
        var ex = Assert.Throws<ContractViolationException>(() => ContractSerializer.DeserializeOrderPlaced(body));
        Assert.Contains("OrderPlaced v1", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_required_field_is_a_contract_violation()
    {
        var node = JsonNode.Parse(File.ReadAllText(GoldenPath))!.AsObject();
        node.Remove("currency");
        Assert.Throws<ContractViolationException>(() => ContractSerializer.DeserializeOrderPlaced(node.ToJsonString()));
    }

    [Theory]
    [InlineData("{\"quantity\":0,\"sku\":\"SKU-MUG-RED\"}", "/items/0/quantity")]
    [InlineData("{\"quantity\":1,\"sku\":\"\"}", "/items/0/sku")]
    public void Invalid_line_values_are_reported_by_pointer(string line, string pointer)
    {
        var node = JsonNode.Parse(File.ReadAllText(GoldenPath))!.AsObject();
        node["items"] = JsonNode.Parse($"[{line}]");
        var ex = Assert.Throws<ContractViolationException>(() => ContractSerializer.DeserializeOrderPlaced(node.ToJsonString()));
        Assert.Contains(pointer, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Lower_case_currency_is_rejected()
    {
        var errors = ContractSerializer.Validate(Sample() with { Currency = "eur" });
        Assert.Contains("/currency must match ^[A-Z]{3}$", errors);
    }
}
