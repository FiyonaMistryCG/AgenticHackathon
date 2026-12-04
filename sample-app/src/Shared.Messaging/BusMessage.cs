namespace SampleShop.Messaging;

/// <summary>Well-known application property names (Azure Service Bus conventions).</summary>
public static class MessageProperties
{
    public const string TraceParent = "traceparent";
    public const string TraceState = "tracestate";
    /// <summary>Legacy Service Bus diagnostic header; carries the same W3C traceparent value.</summary>
    public const string DiagnosticId = "Diagnostic-Id";
    public const string CorrelationId = "correlationId";
    public const string MessageType = "messageType";
    public const string ContractVersion = "contractVersion";
}

/// <summary>Well-known dead-letter reasons.</summary>
public static class DeadLetterReasons
{
    /// <summary>Set by the broker when DeliveryCount exceeds MaxDeliveryCount (same string as Service Bus).</summary>
    public const string MaxDeliveryCountExceeded = "MaxDeliveryCountExceeded";
    /// <summary>Set by consumers when the body violates the message contract.</summary>
    public const string DeserializationFailed = "DeserializationFailed";
}

/// <summary>
/// A brokered message with Service Bus-like semantics. Bodies are UTF-8 JSON strings.
/// Instances are immutable; the bus returns updated copies as delivery state changes.
/// </summary>
public sealed record BusMessage
{
    public required string MessageId { get; init; }
    public required string Body { get; init; }
    public string? CorrelationId { get; init; }
    public IReadOnlyDictionary<string, string> ApplicationProperties { get; init; } = new Dictionary<string, string>();
    public DateTimeOffset EnqueuedAt { get; init; }
    /// <summary>Number of delivery attempts so far (incremented on each receive, as in Service Bus).</summary>
    public int DeliveryCount { get; init; }
    public string? DeadLetterReason { get; init; }
    public string? DeadLetterErrorDescription { get; init; }
}

/// <summary>An outgoing message before the broker assigns delivery state.</summary>
public sealed record OutgoingMessage(
    string MessageId,
    string Body,
    string? CorrelationId = null,
    IReadOnlyDictionary<string, string>? ApplicationProperties = null);
