using System.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SampleShop.FulfilmentWorker.Consumers;
using SampleShop.Messaging;
using SampleShop.OrderService;
using SampleShop.OrderService.Orders;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace SampleShop.FulfilmentWorker.Tests;

/// <summary>
/// Hosts OrderService and FulfilmentWorker components in one process over a shared
/// in-memory bus, the way the seeded-incident scenarios do. No network, no credentials.
/// </summary>
internal sealed class SampleShopHarness : IAsyncDisposable
{
    private readonly ServiceProvider _orderServiceProvider;
    private readonly ServiceProvider _workerProvider;
    private readonly ActivityListener _listener;
    private readonly List<Activity> _stopped = new();

    public SampleShopHarness(IDictionary<string, string?>? workerSettings = null, int maxDeliveryCount = 3)
    {
        Bus = new InMemoryMessageBus(new InMemoryMessageBusOptions { MaxDeliveryCount = maxDeliveryCount });

        var orderServices = new ServiceCollection().AddLogging();
        orderServices.AddSingleton<IMessageBus>(Bus);
        orderServices.AddOrderService();
        _orderServiceProvider = orderServices.BuildServiceProvider();

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["InventoryApi:RetryBaseDelayMs"] = "0",
                ["PaymentGateway:StubLatencyMs"] = "10",
            })
            .AddInMemoryCollection(workerSettings ?? new Dictionary<string, string?>())
            .Build();
        var workerServices = new ServiceCollection().AddLogging();
        workerServices.AddSingleton<IMessageBus>(Bus);
        workerServices.AddFulfilmentWorker(configuration);
        _workerProvider = workerServices.BuildServiceProvider();

        _listener = new ActivityListener
        {
            ShouldListenTo = s => s.Name.StartsWith("SampleShop.", StringComparison.Ordinal),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = a => { lock (_stopped) _stopped.Add(a); },
        };
        ActivitySource.AddActivityListener(_listener);
    }

    public InMemoryMessageBus Bus { get; }

    public IReadOnlyList<Activity> Spans
    {
        get { lock (_stopped) return _stopped.ToArray(); }
    }

    public OrderPlacementService Orders => _orderServiceProvider.GetRequiredService<OrderPlacementService>();

    /// <summary>Runs the worker until the orders queue is empty; returns deliveries handled.</summary>
    public Task<int> DrainAsync()
    {
        var consumer = _workerProvider.GetRequiredService<OrderConsumer>();
        return MessagePump.DrainAsync(Bus, OrderQueueWorker.OrdersQueue, consumer.HandleAsync);
    }

    public static CreateOrderRequest SampleRequest(string? coupon = null) => new()
    {
        CustomerId = "cust-0001",
        Items = [new CreateOrderLine { Sku = "SKU-MUG-BLUE", Quantity = 1 }],
        CouponCode = coupon,
    };

    public async ValueTask DisposeAsync()
    {
        _listener.Dispose();
        await _orderServiceProvider.DisposeAsync();
        await _workerProvider.DisposeAsync();
    }
}
