using Microsoft.Extensions.Configuration;
using SampleShop.Messaging;

namespace SampleShop.FulfilmentWorker.Tests;

/// <summary>
/// Hidden ground-truth acceptance tests for INC-003 (configuration_error): with the production
/// configuration, payments must survive the gateway's documented p99 latency (900 ms).
/// Run only by the evaluation harness; never shown to agents.
/// </summary>
public class Inc003AcceptanceTests
{
    private static Dictionary<string, string?> ProductionSettings()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SampleShop.sln")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        var worker = Path.Combine(dir!.FullName, "src", "FulfilmentWorker");
        return new ConfigurationBuilder()
            .AddJsonFile(Path.Combine(worker, "appsettings.json"), optional: false)
            .AddJsonFile(Path.Combine(worker, "appsettings.Production.json"), optional: false)
            .Build()
            .AsEnumerable()
            .Where(kv => kv.Value is not null)
            .ToDictionary(kv => kv.Key, kv => kv.Value);
    }

    [Fact]
    public async Task Payment_at_p99_gateway_latency_completes_with_production_settings()
    {
        var settings = ProductionSettings();
        settings["PaymentGateway:StubLatencyMs"] = "900";
        await using var shop = new SampleShopHarness(settings, maxDeliveryCount: 1);

        await shop.Orders.PlaceOrderAsync(SampleShopHarness.SampleRequest());

        Assert.Equal(1, await shop.DrainAsync());
        Assert.Empty(await shop.Bus.PeekDeadLettersAsync(OrderQueueWorker.OrdersQueue));
    }

    [Fact]
    public void Production_timeout_is_not_overridden_below_one_second()
    {
        var timeoutMs = int.Parse(ProductionSettings()["PaymentGateway:TimeoutMs"]!);
        Assert.InRange(timeoutMs, 1000, 30000);
    }
}
