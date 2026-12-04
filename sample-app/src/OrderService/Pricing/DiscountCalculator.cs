namespace SampleShop.OrderService.Pricing;

/// <summary>Applies coupon discounts. Orders without a coupon pay the subtotal.</summary>
public sealed class DiscountCalculator
{
    private static readonly IReadOnlyDictionary<string, decimal> PercentOff = new Dictionary<string, decimal>(StringComparer.OrdinalIgnoreCase)
    {
        ["WELCOME10"] = 10m,
        ["SPRING15"] = 15m,
        ["STAFF25"] = 25m,
    };

    public bool IsKnownCoupon(string? couponCode) => couponCode is not null && PercentOff.ContainsKey(couponCode);

    /// <summary>Returns the discount amount (never more than the subtotal), rounded to 2 decimals.</summary>
    public decimal CalculateDiscount(decimal subtotal, string? couponCode)
    {
        if (string.IsNullOrWhiteSpace(couponCode))
        {
            return 0m;
        }

        if (!PercentOff.TryGetValue(couponCode.Trim(), out var percent))
        {
            return 0m;
        }

        var discount = Math.Round(subtotal * percent / 100m, 2, MidpointRounding.ToEven);
        return Math.Min(discount, subtotal);
    }
}
