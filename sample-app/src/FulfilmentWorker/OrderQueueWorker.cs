using SampleShop.FulfilmentWorker.Consumers;
using SampleShop.Messaging;

namespace SampleShop.FulfilmentWorker;

/// <summary>Polls the <c>orders</c> queue and dispatches each delivery to <see cref="OrderConsumer"/>.</summary>
public sealed class OrderQueueWorker : BackgroundService
{
    public const string OrdersQueue = "orders";
    private static readonly TimeSpan IdleDelay = TimeSpan.FromMilliseconds(200);

    private readonly IMessageBus _bus;
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<OrderQueueWorker> _logger;

    public OrderQueueWorker(IMessageBus bus, IServiceScopeFactory scopes, ILogger<OrderQueueWorker> logger)
    {
        _bus = bus;
        _scopes = scopes;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Listening on queue {Queue}", OrdersQueue);
        while (!stoppingToken.IsCancellationRequested)
        {
            using var scope = _scopes.CreateScope();
            var consumer = scope.ServiceProvider.GetRequiredService<OrderConsumer>();
            var handled = await MessagePump.ProcessOneAsync(_bus, OrdersQueue, consumer.HandleAsync, stoppingToken);
            if (!handled)
            {
                try
                {
                    await Task.Delay(IdleDelay, stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }
}
