using System.Diagnostics;

namespace SampleShop.Messaging;

/// <summary>What a handler wants done with a received message.</summary>
public abstract record MessageDisposition
{
    public static MessageDisposition Complete { get; } = new CompleteDisposition();

    public static MessageDisposition DeadLetter(string reason, string? errorDescription) =>
        new DeadLetterDisposition(reason, errorDescription);

    public sealed record CompleteDisposition : MessageDisposition;

    public sealed record DeadLetterDisposition(string Reason, string? ErrorDescription) : MessageDisposition;
}

public delegate Task<MessageDisposition> MessageHandler(BusMessage message, CancellationToken cancellationToken);

/// <summary>
/// Receives one message, runs the handler inside a consumer span parented to the producer's
/// trace context, then settles it. Handler exceptions abandon the message (redelivery, then
/// dead-letter at MaxDeliveryCount), matching the Service Bus processor default.
/// </summary>
public static class MessagePump
{
    /// <returns><c>false</c> when the queue was empty.</returns>
    public static async Task<bool> ProcessOneAsync(IMessageBus bus, string queue, MessageHandler handler, CancellationToken cancellationToken = default)
    {
        var message = await bus.ReceiveAsync(queue, cancellationToken).ConfigureAwait(false);
        if (message is null)
        {
            return false;
        }

        var parent = MessagingTelemetry.ExtractParent(message) ?? default;
        using var activity = MessagingTelemetry.Source.StartActivity($"{queue} process", ActivityKind.Consumer, parent);
        activity?.SetTag("messaging.system", "servicebus");
        activity?.SetTag("messaging.destination.name", queue);
        activity?.SetTag("messaging.message.id", message.MessageId);
        activity?.SetTag("messaging.servicebus.message.delivery_count", message.DeliveryCount);
        if (message.CorrelationId is not null)
        {
            activity?.SetTag("messaging.message.conversation_id", message.CorrelationId);
        }

        MessageDisposition disposition;
        try
        {
            disposition = await handler(message, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            activity?.SetStatus(ActivityStatusCode.Error, $"{ex.GetType().Name}: {ex.Message}");
            activity?.SetTag("exception.type", ex.GetType().FullName);
            await bus.AbandonAsync(queue, message, cancellationToken).ConfigureAwait(false);
            return true;
        }

        switch (disposition)
        {
            case MessageDisposition.DeadLetterDisposition dl:
                activity?.SetStatus(ActivityStatusCode.Error, $"{dl.Reason}: {dl.ErrorDescription}");
                await bus.DeadLetterAsync(queue, message, dl.Reason, dl.ErrorDescription, cancellationToken).ConfigureAwait(false);
                break;
            default:
                await bus.CompleteAsync(queue, message, cancellationToken).ConfigureAwait(false);
                break;
        }

        return true;
    }

    /// <summary>Processes until the queue is empty; returns the number of deliveries handled.</summary>
    public static async Task<int> DrainAsync(IMessageBus bus, string queue, MessageHandler handler, CancellationToken cancellationToken = default)
    {
        var handled = 0;
        while (await ProcessOneAsync(bus, queue, handler, cancellationToken).ConfigureAwait(false))
        {
            handled++;
        }

        return handled;
    }
}
