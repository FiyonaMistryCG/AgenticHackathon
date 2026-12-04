using System.Net.Http.Json;
using SampleShop.Contracts;

namespace SampleShop.FulfilmentWorker.Dependencies;

public sealed class PaymentDeclinedException : Exception
{
    public PaymentDeclinedException(string message) : base(message) { }
}

/// <summary>Typed client for the (stubbed) payment gateway. The timeout is applied via <see cref="HttpClient.Timeout"/>.</summary>
public sealed class PaymentGatewayClient
{
    private readonly HttpClient _http;

    public PaymentGatewayClient(HttpClient http) => _http = http;

    public async Task ChargeAsync(OrderPlaced order, CancellationToken cancellationToken = default)
    {
        using var response = await _http.PostAsJsonAsync(
            "charges",
            new { orderId = order.OrderId, amount = order.TotalAmount, currency = order.Currency },
            cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new PaymentDeclinedException(
                $"Payment for order {order.OrderId} failed with HTTP {(int)response.StatusCode}.");
        }
    }
}
