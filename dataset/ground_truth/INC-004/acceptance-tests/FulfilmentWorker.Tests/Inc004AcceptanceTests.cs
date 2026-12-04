namespace SampleShop.FulfilmentWorker.Tests;

/// <summary>
/// Hidden ground-truth acceptance tests for INC-004 (dependency_failure): transient Inventory API
/// failures (HTTP 503) must be retried inside one delivery, so orders survive a 503 burst even when
/// the broker allows a single delivery. Run only by the evaluation harness; never shown to agents.
/// </summary>
public class Inc004AcceptanceTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task Order_completes_on_single_delivery_despite_503_burst(int transientFailures)
    {
        await using var shop = new SampleShopHarness(
            new Dictionary<string, string?>
            {
                ["InventoryApi:StubTransientFailures"] = transientFailures.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["InventoryApi:MaxRetries"] = "3",
            },
            maxDeliveryCount: 1);

        await shop.Orders.PlaceOrderAsync(SampleShopHarness.SampleRequest());

        Assert.Equal(1, await shop.DrainAsync());
        Assert.Empty(await shop.Bus.PeekDeadLettersAsync(OrderQueueWorker.OrdersQueue));
    }

    [Fact]
    public async Task Several_orders_during_a_503_burst_are_all_fulfilled()
    {
        await using var shop = new SampleShopHarness(
            new Dictionary<string, string?> { ["InventoryApi:StubTransientFailures"] = "2" },
            maxDeliveryCount: 1);

        for (var i = 0; i < 3; i++)
        {
            await shop.Orders.PlaceOrderAsync(SampleShopHarness.SampleRequest());
        }

        Assert.Equal(3, await shop.DrainAsync());
        Assert.Empty(await shop.Bus.PeekDeadLettersAsync(OrderQueueWorker.OrdersQueue));
    }
}
