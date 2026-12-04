namespace SampleShop.FulfilmentWorker.Dependencies;

public sealed class InventoryApiOptions
{
    public const string SectionName = "InventoryApi";

    /// <summary>Fictional, non-resolvable host (RFC 2606 <c>.invalid</c>); requests are served by an in-process stub.</summary>
    public string BaseAddress { get; set; } = "http://inventory.sampleshop.invalid/";

    /// <summary>Retries for transient failures (HTTP 502/503/504 or connection errors).</summary>
    public int MaxRetries { get; set; } = 3;

    public int RetryBaseDelayMs { get; set; } = 20;

    /// <summary>Stub behaviour: the first N requests return 503 (simulates a flaky dependency).</summary>
    public int StubTransientFailures { get; set; }
}

public sealed class PaymentGatewayOptions
{
    public const string SectionName = "PaymentGateway";

    public string BaseAddress { get; set; } = "http://payments.sampleshop.invalid/";

    /// <summary>Client-side request timeout.</summary>
    public int TimeoutMs { get; set; } = 5000;

    /// <summary>Stub behaviour: simulated gateway latency.</summary>
    public int StubLatencyMs { get; set; } = 120;
    /// <summary>Stub behaviour: size of the simulated host ephemeral-port range (see <see cref="EphemeralPortPool"/>).</summary>
    public int StubEphemeralPorts { get; set; } = 64;
}
