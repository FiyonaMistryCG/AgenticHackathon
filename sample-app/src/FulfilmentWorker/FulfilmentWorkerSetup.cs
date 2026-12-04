using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using SampleShop.FulfilmentWorker.Consumers;
using SampleShop.FulfilmentWorker.Dependencies;
using SampleShop.Messaging;

namespace SampleShop.FulfilmentWorker;

public static class FulfilmentWorkerSetup
{
    public const string ServiceName = "FulfilmentWorker";

    /// <summary>
    /// Registers the consumer and its dependency clients. The Inventory API and payment gateway
    /// are served by in-process stub handlers, so no network or credentials are needed.
    /// Uses an in-memory bus unless an <see cref="IMessageBus"/> is already registered.
    /// </summary>
    public static IServiceCollection AddFulfilmentWorker(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<InventoryApiOptions>(configuration.GetSection(InventoryApiOptions.SectionName));
        services.Configure<PaymentGatewayOptions>(configuration.GetSection(PaymentGatewayOptions.SectionName));
        services.TryAddSingleton<IMessageBus>(_ => new InMemoryMessageBus());
        services.TryAddSingleton(sp =>
            new EphemeralPortPool(sp.GetRequiredService<IOptions<PaymentGatewayOptions>>().Value.StubEphemeralPorts));
        services.TryAddSingleton<DependencyTransport>();

        services.AddHttpClient<InventoryApiClient>((sp, http) =>
            {
                var options = sp.GetRequiredService<IOptions<InventoryApiOptions>>().Value;
                http.BaseAddress = new Uri(options.BaseAddress);
            })
            .ConfigurePrimaryHttpMessageHandler(sp =>
                new StubInventoryHandler(sp.GetRequiredService<IOptions<InventoryApiOptions>>().Value.StubTransientFailures))
            .AddHttpMessageHandler(sp =>
            {
                var options = sp.GetRequiredService<IOptions<InventoryApiOptions>>().Value;
                return new TransientRetryHandler(options.MaxRetries, options.RetryBaseDelayMs);
            });

        services.AddHttpClient<PaymentGatewayClient>((sp, http) =>
            {
                var options = sp.GetRequiredService<IOptions<PaymentGatewayOptions>>().Value;
                http.BaseAddress = new Uri(options.BaseAddress);
                http.Timeout = TimeSpan.FromMilliseconds(options.TimeoutMs);
            })
            .ConfigurePrimaryHttpMessageHandler(sp =>
                sp.GetRequiredService<DependencyTransport>().CreatePaymentGatewayHandler(
                    sp.GetRequiredService<IOptions<PaymentGatewayOptions>>().Value));

        services.AddTransient<OrderConsumer>();
        return services;
    }
}
