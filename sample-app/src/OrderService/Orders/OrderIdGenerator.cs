using System.Globalization;

namespace SampleShop.OrderService.Orders;

public interface IOrderIdGenerator
{
    string Next();
}

/// <summary>Deterministic per-process ids (<c>ord-000001</c>, ...) so replayed scenarios produce stable telemetry.</summary>
public sealed class SequentialOrderIdGenerator : IOrderIdGenerator
{
    private long _next;

    public string Next() => string.Create(CultureInfo.InvariantCulture, $"ord-{Interlocked.Increment(ref _next):D6}");
}
