using Microsoft.Extensions.DependencyInjection;
using SampleShop.Contracts;
using SampleShop.Messaging;
using SampleShop.OrderService.Orders;

namespace SampleShop.OrderService.Tests;

public class OrderPlacementServiceTests
{
    private static (OrderPlacementService Service, InMemoryMessageBus Bus) Create()
    {
        var bus = new InMemoryMessageBus();
        var services = new ServiceCollection().AddLogging();
        services.AddSingleton<IMessageBus>(bus);
        services.AddOrderService();
        return (services.BuildServiceProvider().GetRequiredService<OrderPlacementService>(), bus);
    }

    [Fact]
    public async Task Places_order_and_publishes_a_valid_v1_message()
    {
        var (service, bus) = Create();

        var placed = await service.PlaceOrderAsync(new CreateOrderRequest
        {
            CustomerId = "cust-0001",
            Items = [new CreateOrderLine { Sku = "SKU-MUG-RED", Quantity = 2 }, new CreateOrderLine { Sku = "SKU-CAP-01", Quantity = 1 }],
            CouponCode = "WELCOME10",
        });

        Assert.Equal("ord-000001", placed.OrderId);
        Assert.Equal(36.00m, placed.TotalAmount); // (2*12.50 + 15.00) - 10%
        Assert.Equal("EUR", placed.Currency);

        var message = await bus.ReceiveAsync(OrderPlacementService.OrdersQueue);
        Assert.NotNull(message);
        Assert.Equal("ord-000001", message!.CorrelationId);
        Assert.Equal(OrderPlaced.MessageType, message.ApplicationProperties[MessageProperties.MessageType]);
        var body = ContractSerializer.DeserializeOrderPlaced(message.Body);
        Assert.Equal(placed.OrderId, body.OrderId);
        Assert.Equal(2, body.Items.Count);
    }

    [Fact]
    public async Task Order_without_coupon_pays_subtotal()
    {
        var (service, _) = Create();
        var placed = await service.PlaceOrderAsync(new CreateOrderRequest
        {
            CustomerId = "cust-0002",
            Items = [new CreateOrderLine { Sku = "SKU-TEE-M", Quantity = 1 }],
        });

        Assert.Null(placed.CouponCode);
        Assert.Equal(19.99m, placed.TotalAmount);
    }

    [Fact]
    public async Task Invalid_request_is_rejected_with_every_error_and_nothing_published()
    {
        var (service, bus) = Create();

        var ex = await Assert.ThrowsAsync<OrderValidationException>(() => service.PlaceOrderAsync(new CreateOrderRequest
        {
            Items = [new CreateOrderLine { Sku = "SKU-UNKNOWN", Quantity = 1 }, new CreateOrderLine { Sku = "SKU-CAP-01", Quantity = 0 }],
            Currency = "eur",
        }));

        Assert.Equal(["currency", "customerId", "items[0].sku", "items[1].quantity"], ex.Errors.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(0, bus.ActiveCount(OrderPlacementService.OrdersQueue));
    }
}
