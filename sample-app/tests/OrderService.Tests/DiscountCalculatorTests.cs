using SampleShop.OrderService.Pricing;

namespace SampleShop.OrderService.Tests;

public class DiscountCalculatorTests
{
    private readonly DiscountCalculator _calculator = new();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Order_without_coupon_gets_no_discount(string? coupon)
    {
        Assert.Equal(0m, _calculator.CalculateDiscount(40m, coupon));
    }

    [Theory]
    [InlineData("WELCOME10", 100.00, 10.00)]
    [InlineData("spring15", 40.00, 6.00)]
    [InlineData("STAFF25", 19.99, 5.00)]
    public void Known_coupon_applies_percentage(string coupon, double subtotal, double expected)
    {
        Assert.Equal((decimal)expected, _calculator.CalculateDiscount((decimal)subtotal, coupon));
    }

    [Fact]
    public void Unknown_coupon_gets_no_discount()
    {
        Assert.Equal(0m, _calculator.CalculateDiscount(40m, "NOT-A-COUPON"));
    }
}
