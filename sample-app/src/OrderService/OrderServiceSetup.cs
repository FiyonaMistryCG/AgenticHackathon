using Microsoft.Extensions.DependencyInjection.Extensions;
using SampleShop.Messaging;
using SampleShop.OrderService.Orders;
using SampleShop.OrderService.Pricing;

namespace SampleShop.OrderService;

public static class OrderServiceSetup
{
    public const string ServiceName = "OrderService";

    /// <summary>Registers OrderService components. Uses an in-memory bus unless an <see cref="IMessageBus"/> is already registered.</summary>
    public static IServiceCollection AddOrderService(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IOrderIdGenerator, SequentialOrderIdGenerator>();
        services.TryAddSingleton<IMessageBus>(_ => new InMemoryMessageBus());
        services.AddSingleton<Catalog>();
        services.AddSingleton<DiscountCalculator>();
        services.AddSingleton<OrderPlacementService>();

        return services;
    }

    public static IEndpointRouteBuilder MapOrderEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/health", () => Results.Ok(new { status = "ok", service = ServiceName }));

        app.MapPost("/orders", async (CreateOrderRequest request, OrderPlacementService orders, CancellationToken ct) =>
        {
            try
            {
                var placed = await orders.PlaceOrderAsync(request, ct);
                return Results.Created($"/orders/{placed.OrderId}", new CreateOrderResponse(placed.OrderId, placed.TotalAmount, placed.Currency));
            }
            catch (OrderValidationException ex)
            {
                return Results.ValidationProblem(ex.Errors.ToDictionary(e => e.Key, e => e.Value, StringComparer.Ordinal));
            }
        });

        return app;
    }
}
