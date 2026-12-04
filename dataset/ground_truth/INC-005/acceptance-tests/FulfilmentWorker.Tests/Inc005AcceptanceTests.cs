using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SampleShop.FulfilmentWorker.Dependencies;
using SampleShop.Messaging;

namespace SampleShop.FulfilmentWorker.Tests;

/// <summary>
/// Hidden ground-truth acceptance tests for INC-005 (resource_exhaustion): payment traffic must
/// reuse pooled connections, so sustained load never exhausts the host's ephemeral ports.
/// Run only by the evaluation harness; never shown to agents.
/// </summary>
public class Inc005AcceptanceTests
{
    [Fact]
    public async Task Sustained_load_with_a_small_port_range_fulfils_every_order()
    {
        const int orders = 50;
        await using var shop = new SampleShopHarness(
            new Dictionary<string, string?>
            {
                ["PaymentGateway:StubLatencyMs"] = "0",
                ["PaymentGateway:StubEphemeralPorts"] = "4",
            },
            maxDeliveryCount: 1);

        for (var i = 0; i < orders; i++)
        {
            await shop.Orders.PlaceOrderAsync(SampleShopHarness.SampleRequest());
        }

        Assert.Equal(orders, await shop.DrainAsync());
        Assert.Empty(await shop.Bus.PeekDeadLettersAsync(OrderQueueWorker.OrdersQueue));
    }

    [Fact]
    public async Task Payment_charges_hold_a_bounded_number_of_ports()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["PaymentGateway:StubLatencyMs"] = "0",
                ["PaymentGateway:StubEphemeralPorts"] = "64",
            })
            .Build();
        var services = new ServiceCollection().AddLogging();
        services.AddSingleton<IMessageBus>(new InMemoryMessageBus());
        services.AddFulfilmentWorker(configuration);
        await using var provider = services.BuildServiceProvider();

        for (var i = 0; i < 30; i++)
        {
            using var scope = provider.CreateScope();
            var payments = scope.ServiceProvider.GetRequiredService<PaymentGatewayClient>();
            var order = SampleShop.Contracts.ContractSerializer.DeserializeOrderPlaced(
                $$"""{"orderId":"ord-{{i:D6}}","customerId":"cust-0001","items":[{"sku":"SKU-MUG-RED","quantity":1}],"couponCode":null,"totalAmount":12.5,"currency":"EUR","placedAt":"2026-01-20T08:00:00+00:00"}""");
            await payments.ChargeAsync(order);
        }

        Assert.InRange(provider.GetRequiredService<EphemeralPortPool>().Leased, 1, 2);
    }
}
