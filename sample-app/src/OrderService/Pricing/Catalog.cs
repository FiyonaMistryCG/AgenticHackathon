namespace SampleShop.OrderService.Pricing;

/// <summary>Fictional product catalogue (unit prices in the order currency).</summary>
public sealed class Catalog
{
    private static readonly IReadOnlyDictionary<string, decimal> Prices = new Dictionary<string, decimal>(StringComparer.Ordinal)
    {
        ["SKU-MUG-RED"] = 12.50m,
        ["SKU-MUG-BLUE"] = 12.50m,
        ["SKU-TEE-M"] = 19.99m,
        ["SKU-TEE-L"] = 19.99m,
        ["SKU-CAP-01"] = 15.00m,
        ["SKU-BOTTLE-750"] = 24.00m,
    };

    public bool TryGetUnitPrice(string sku, out decimal unitPrice) => Prices.TryGetValue(sku, out unitPrice);
}
