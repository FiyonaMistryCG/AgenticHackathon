using System.Net.Http.Json;
using SampleShop.Contracts;

namespace SampleShop.FulfilmentWorker.Dependencies;

public sealed class InventoryUnavailableException : Exception
{
    public InventoryUnavailableException(string message) : base(message) { }
}

/// <summary>Typed client for the (stubbed) Inventory API. Transient-failure retries come from <see cref="TransientRetryHandler"/>.</summary>
public sealed class InventoryApiClient
{
    private readonly HttpClient _http;

    public InventoryApiClient(HttpClient http) => _http = http;

    public async Task ReserveAsync(OrderPlaced order, CancellationToken cancellationToken = default)
    {
        using var response = await _http.PostAsJsonAsync(
            "reservations",
            new { orderId = order.OrderId, items = order.Items },
            cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new InventoryUnavailableException(
                $"Inventory reservation for order {order.OrderId} failed with HTTP {(int)response.StatusCode}.");
        }
    }
}
