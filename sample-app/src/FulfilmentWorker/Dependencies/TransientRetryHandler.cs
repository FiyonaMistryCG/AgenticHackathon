using System.Net;

namespace SampleShop.FulfilmentWorker.Dependencies;

/// <summary>
/// Retries idempotent dependency calls on transient failures (HTTP 502/503/504, connection errors)
/// with linear back-off.
/// </summary>
public sealed class TransientRetryHandler : DelegatingHandler
{
    private readonly int _maxRetries;
    private readonly TimeSpan _baseDelay;

    public TransientRetryHandler(int maxRetries, int baseDelayMs)
    {
        _maxRetries = Math.Max(0, maxRetries);
        _baseDelay = TimeSpan.FromMilliseconds(Math.Max(0, baseDelayMs));
    }

    public static bool IsTransient(HttpStatusCode status) =>
        status is HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            HttpResponseMessage response;
            try
            {
                response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException) when (attempt < _maxRetries)
            {
                await DelayAsync(attempt, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (!IsTransient(response.StatusCode) || attempt >= _maxRetries)
            {
                return response;
            }

            response.Dispose();
            await DelayAsync(attempt, cancellationToken).ConfigureAwait(false);
        }
    }

    private Task DelayAsync(int attempt, CancellationToken cancellationToken) =>
        _baseDelay > TimeSpan.Zero ? Task.Delay(_baseDelay * (attempt + 1), cancellationToken) : Task.CompletedTask;
}
