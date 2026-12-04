namespace SampleShop.FulfilmentWorker.Dependencies;
/// <summary>
/// Creates the primary (transport) handler for dependency clients. In production this is where a
/// <see cref="SocketsHttpHandler"/> would be built; the sample returns in-process stubs bound to the
/// simulated host port range. Every handler is its own connection pool, so handlers must be pooled
/// by IHttpClientFactory rather than created per request.
/// </summary>
public sealed class DependencyTransport
{
    private readonly EphemeralPortPool _ports;
    public DependencyTransport(EphemeralPortPool ports) => _ports = ports;
    public HttpMessageHandler CreatePaymentGatewayHandler(PaymentGatewayOptions options) =>
        new StubPaymentGatewayHandler(options.StubLatencyMs, _ports);
}
