using Microsoft.Extensions.DependencyInjection;
using SampleShop.Messaging;
using SampleShop.OrderService.Orders;
using SampleShop.OrderService.Pricing;

namespace SampleShop.OrderService.Tests;

/// <summary>
/// Hidden ground-truth acceptance tests for INC-001 (code_defect): bulk orders placed without a
/// coupon must be priced with the bulk discount instead of failing with NullReferenceException.
/// Run only by the evaluation harness; never shown to agents.
/// </summary>
public class Inc001AcceptanceTests
{
    private static OrderPlacementService CreateService()
    {
        var services = new ServiceCollection().AddLogging();
        services.AddSingleton<IMessageBus>(new InMemoryMessageBus());
        services.AddOrderService();
        return services.BuildServiceProvider().GetRequiredService<OrderPlacementService>();
    }

    [Fact]
    public async Task Bulk_order_without_coupon_is_placed_with_bulk_discount()
    {
        var placed = await CreateService().PlaceOrderAsync(new CreateOrderRequest
        {
            CustomerId = "cust-0042",
            Items = [new CreateOrderLine { Sku = "SKU-BOTTLE-750", Quantity = 5 }],
        });

        Assert.Null(placed.CouponCode);
        Assert.Equal(114.00m, placed.TotalAmount); // 5 * 24.00 = 120.00, minus 5 %
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void Blank_or_missing_coupon_on_threshold_order_gets_bulk_discount(string? coupon)
    {
        Assert.Equal(5.00m, new DiscountCalculator().CalculateDiscount(DiscountCalculator.BulkOrderThreshold, coupon));
    }

    [Fact]
    public void Small_order_without_coupon_still_pays_subtotal()
    {
        Assert.Equal(0m, new DiscountCalculator().CalculateDiscount(99.99m, null));
    }
}
