using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SampleShop.FulfilmentWorker.Dependencies;

/// <summary>In-process stand-in for the Inventory API. No network access.</summary>
public sealed class StubInventoryHandler : HttpMessageHandler
{
    private int _remainingFailures;

    public StubInventoryHandler(int transientFailures) => _remainingFailures = Math.Max(0, transientFailures);

    private int _requestCount;

    public int RequestCount => Volatile.Read(ref _requestCount);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _requestCount);
        if (Interlocked.Decrement(ref _remainingFailures) >= 0)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            {
                RequestMessage = request,
                Content = new StringContent("{\"error\":\"inventory temporarily unavailable\"}", Encoding.UTF8, "application/json"),
            });
        }

        Interlocked.Exchange(ref _remainingFailures, 0);
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new StringContent("{\"reserved\":true}", Encoding.UTF8, "application/json"),
        });
    }
}

/// <summary>
/// Models the host's ephemeral TCP port range for the in-process stubs. Each connection pool
/// (primary handler instance) takes one port on its first request. A disposed pool's port stays
/// in TIME_WAIT for minutes, so within one process run leased ports are never returned. Once the
/// range is used up, requests fail the way Windows reports socket exhaustion (WSAEADDRINUSE).
/// </summary>
public sealed class EphemeralPortPool
{
    private int _leased;

    public EphemeralPortPool(int capacity)
    {
        if (capacity < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity), "capacity must be >= 1");
        }

        Capacity = capacity;
    }

    public int Capacity { get; }

    /// <summary>Ports currently held (by live connection pools or in TIME_WAIT).</summary>
    public int Leased => Math.Min(Volatile.Read(ref _leased), Capacity);

    public void Lease(Uri? target)
    {
        if (Interlocked.Increment(ref _leased) > Capacity)
        {
            Interlocked.Decrement(ref _leased);
            throw new HttpRequestException(
                $"Only one usage of each socket address (protocol/network address/port) is normally permitted. ({target?.Authority})",
                new SocketException((int)SocketError.AddressAlreadyInUse));
        }
    }
}

/// <summary>
/// In-process stand-in for the payment gateway with configurable latency. No network access.
/// When given an <see cref="EphemeralPortPool"/>, the handler (one connection pool) leases a port on first use.
/// </summary>
public sealed class StubPaymentGatewayHandler : HttpMessageHandler
{
    private readonly TimeSpan _latency;
    private readonly EphemeralPortPool? _ports;
    private int _connected;

    public StubPaymentGatewayHandler(int latencyMs, EphemeralPortPool? ports = null)
    {
        _latency = TimeSpan.FromMilliseconds(Math.Max(0, latencyMs));
        _ports = ports;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (_ports is not null && Interlocked.CompareExchange(ref _connected, 1, 0) == 0)
        {
            try
            {
                _ports.Lease(request.RequestUri);
            }
            catch
            {
                Volatile.Write(ref _connected, 0);
                throw;
            }
        }

        if (_latency > TimeSpan.Zero)
        {
            await Task.Delay(_latency, cancellationToken).ConfigureAwait(false);
        }

        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new StringContent("{\"status\":\"captured\"}", Encoding.UTF8, "application/json"),
        };
    }
}
