namespace SampleShop.Messaging;

/// <summary>
/// Queue abstraction compatible with Azure Service Bus peek-lock semantics:
/// receive locks a message and increments DeliveryCount; the consumer then completes,
/// abandons (redeliver), or dead-letters it. Abandoning past MaxDeliveryCount moves the
/// message to the dead-letter sub-queue with reason <see cref="DeadLetterReasons.MaxDeliveryCountExceeded"/>.
/// </summary>
public interface IMessageBus
{
    /// <summary>Publishes a message. Implementations stamp the current W3C trace context into application properties.</summary>
    Task PublishAsync(string queue, OutgoingMessage message, CancellationToken cancellationToken = default);

    /// <summary>Receives (peek-lock) the next active message, or <c>null</c> when the queue is empty.</summary>
    Task<BusMessage?> ReceiveAsync(string queue, CancellationToken cancellationToken = default);

    Task CompleteAsync(string queue, BusMessage message, CancellationToken cancellationToken = default);

    Task AbandonAsync(string queue, BusMessage message, CancellationToken cancellationToken = default);

    Task DeadLetterAsync(string queue, BusMessage message, string reason, string? errorDescription, CancellationToken cancellationToken = default);

    /// <summary>Read-only view of the dead-letter sub-queue (<c>queue/$DeadLetterQueue</c>).</summary>
    Task<IReadOnlyList<BusMessage>> PeekDeadLettersAsync(string queue, CancellationToken cancellationToken = default);

    /// <summary>Number of active (not dead-lettered, not locked) messages.</summary>
    int ActiveCount(string queue);
}
