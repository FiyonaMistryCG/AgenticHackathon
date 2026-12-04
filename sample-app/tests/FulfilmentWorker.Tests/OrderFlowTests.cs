using System.Diagnostics;
using SampleShop.Messaging;

namespace SampleShop.FulfilmentWorker.Tests;

public class OrderFlowTests
{
    private const string Queue = OrderQueueWorker.OrdersQueue;

    [Fact]
    public async Task Placed_order_is_fulfilled_and_trace_spans_both_services()
    {
        await using var shop = new SampleShopHarness();
        ActivityTraceId traceId;
        using (var root = new Activity("POST /orders").Start())
        {
            traceId = root.TraceId;
            await shop.Orders.PlaceOrderAsync(SampleShopHarness.SampleRequest("WELCOME10"));
        }

        Assert.Equal(1, await shop.DrainAsync());

        Assert.Equal(0, shop.Bus.ActiveCount(Queue));
        Assert.Empty(await shop.Bus.PeekDeadLettersAsync(Queue));
        var trace = shop.Spans.Where(s => s.TraceId == traceId).ToList();
        Assert.Contains(trace, s => s.Source.Name == "SampleShop.OrderService" && s.DisplayName == "PlaceOrder");
        Assert.Contains(trace, s => s.Kind == ActivityKind.Producer && s.DisplayName == $"{Queue} publish");
        var consumer = Assert.Single(trace, s => s.Kind == ActivityKind.Consumer);
        Assert.Equal(ActivityStatusCode.Unset, consumer.Status);
    }

    [Fact]
    public async Task Contract_violation_is_dead_lettered_once_with_trace_context()
    {
        await using var shop = new SampleShopHarness();
        using (new Activity("producer").Start())
        {
            await shop.Bus.PublishAsync(Queue, new OutgoingMessage(
                "msg-bad-1",
                """{"orderId":"ord-9","customerRef":"cust-0001","items":[{"sku":"SKU-MUG-RED","quantity":1}],"couponCode":null,"totalAmount":12.5,"currency":"EUR","placedAt":"2026-01-15T09:58:02+00:00"}""",
                CorrelationId: "ord-9"));
        }

        Assert.Equal(1, await shop.DrainAsync());

        var dead = Assert.Single(await shop.Bus.PeekDeadLettersAsync(Queue));
        Assert.Equal(DeadLetterReasons.DeserializationFailed, dead.DeadLetterReason);
        Assert.Equal(1, dead.DeliveryCount);
        Assert.Contains("customerRef", dead.DeadLetterErrorDescription, StringComparison.Ordinal);
        Assert.True(dead.ApplicationProperties.ContainsKey(MessageProperties.TraceParent));
        Assert.Equal("ord-9", dead.ApplicationProperties[MessageProperties.CorrelationId]);
    }

    [Fact]
    public async Task Transient_inventory_failures_are_retried_and_the_order_completes()
    {
        await using var shop = new SampleShopHarness(new Dictionary<string, string?>
        {
            ["InventoryApi:StubTransientFailures"] = "2",
            ["InventoryApi:MaxRetries"] = "3",
        });
        await shop.Orders.PlaceOrderAsync(SampleShopHarness.SampleRequest());

        Assert.Equal(1, await shop.DrainAsync());
        Assert.Empty(await shop.Bus.PeekDeadLettersAsync(Queue));
    }

    [Fact]
    public async Task Payment_timeout_shorter_than_gateway_latency_exhausts_deliveries()
    {
        await using var shop = new SampleShopHarness(
            new Dictionary<string, string?>
            {
                ["PaymentGateway:TimeoutMs"] = "20",
                ["PaymentGateway:StubLatencyMs"] = "500",
            },
            maxDeliveryCount: 2);
        await shop.Orders.PlaceOrderAsync(SampleShopHarness.SampleRequest());

        Assert.Equal(2, await shop.DrainAsync());
        var dead = Assert.Single(await shop.Bus.PeekDeadLettersAsync(Queue));
        Assert.Equal(DeadLetterReasons.MaxDeliveryCountExceeded, dead.DeadLetterReason);
        Assert.Equal(2, dead.DeliveryCount);
    }
}
