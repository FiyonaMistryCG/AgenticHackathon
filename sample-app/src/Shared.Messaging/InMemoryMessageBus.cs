using System.Diagnostics;

namespace SampleShop.Messaging;

public sealed class InMemoryMessageBusOptions
{
    /// <summary>Service Bus default is 10.</summary>
    public int MaxDeliveryCount { get; set; } = 10;
}

/// <summary>
/// Thread-safe in-process broker modelling Azure Service Bus queue semantics
/// (peek-lock, DeliveryCount, MaxDeliveryCount, dead-letter sub-queue with reason/description).
/// No network access, no credentials.
/// </summary>
public sealed class InMemoryMessageBus : IMessageBus
{
    private readonly object _gate = new();
    private readonly Dictionary<string, QueueState> _queues = new(StringComparer.Ordinal);
    private readonly TimeProvider _clock;

    public InMemoryMessageBus(InMemoryMessageBusOptions? options = null, TimeProvider? clock = null)
    {
        Options = options ?? new InMemoryMessageBusOptions();
        if (Options.MaxDeliveryCount < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxDeliveryCount must be >= 1");
        }

        _clock = clock ?? TimeProvider.System;
    }

    public InMemoryMessageBusOptions Options { get; }

    public Task PublishAsync(string queue, OutgoingMessage message, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(queue);
        ArgumentNullException.ThrowIfNull(message);
        cancellationToken.ThrowIfCancellationRequested();

        using var activity = MessagingTelemetry.Source.StartActivity($"{queue} publish", ActivityKind.Producer);
        activity?.SetTag("messaging.system", "servicebus");
        activity?.SetTag("messaging.destination.name", queue);
        activity?.SetTag("messaging.message.id", message.MessageId);

        var properties = new Dictionary<string, string>(message.ApplicationProperties ?? new Dictionary<string, string>(), StringComparer.Ordinal);
        var context = Activity.Current;
        if (context is not null && context.IdFormat == ActivityIdFormat.W3C && context.Id is { } traceParent)
        {
            properties[MessageProperties.TraceParent] = traceParent;
            properties[MessageProperties.DiagnosticId] = traceParent;
            if (!string.IsNullOrEmpty(context.TraceStateString))
            {
                properties[MessageProperties.TraceState] = context.TraceStateString;
            }
        }

        if (message.CorrelationId is not null)
        {
            properties[MessageProperties.CorrelationId] = message.CorrelationId;
        }

        var stored = new BusMessage
        {
            MessageId = message.MessageId,
            Body = message.Body,
            CorrelationId = message.CorrelationId,
            ApplicationProperties = properties,
            EnqueuedAt = _clock.GetUtcNow(),
            DeliveryCount = 0,
        };

        lock (_gate)
        {
            State(queue).Active.AddLast(stored);
        }

        return Task.CompletedTask;
    }

    public Task<BusMessage?> ReceiveAsync(string queue, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(queue);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            var state = State(queue);
            var node = state.Active.First;
            if (node is null)
            {
                return Task.FromResult<BusMessage?>(null);
            }

            state.Active.RemoveFirst();
            var locked = node.Value with { DeliveryCount = node.Value.DeliveryCount + 1 };
            state.Locked[locked.MessageId] = locked;
            return Task.FromResult<BusMessage?>(locked);
        }
    }

    public Task CompleteAsync(string queue, BusMessage message, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            TakeLocked(queue, message);
        }

        return Task.CompletedTask;
    }

    public Task AbandonAsync(string queue, BusMessage message, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            var locked = TakeLocked(queue, message);
            var state = State(queue);
            if (locked.DeliveryCount >= Options.MaxDeliveryCount)
            {
                state.DeadLetters.Add(locked with
                {
                    DeadLetterReason = DeadLetterReasons.MaxDeliveryCountExceeded,
                    DeadLetterErrorDescription = $"Message could not be consumed after {Options.MaxDeliveryCount} delivery attempts.",
                });
            }
            else
            {
                // Service Bus redelivers abandoned messages; put it back at the head.
                state.Active.AddFirst(locked);
            }
        }

        return Task.CompletedTask;
    }

    public Task DeadLetterAsync(string queue, BusMessage message, string reason, string? errorDescription, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(reason);
        lock (_gate)
        {
            var locked = TakeLocked(queue, message);
            State(queue).DeadLetters.Add(locked with
            {
                DeadLetterReason = reason,
                DeadLetterErrorDescription = errorDescription,
            });
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<BusMessage>> PeekDeadLettersAsync(string queue, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<BusMessage>>(State(queue).DeadLetters.ToArray());
        }
    }

    public int ActiveCount(string queue)
    {
        lock (_gate)
        {
            return State(queue).Active.Count;
        }
    }

    private QueueState State(string queue)
    {
        if (!_queues.TryGetValue(queue, out var state))
        {
            state = new QueueState();
            _queues[queue] = state;
        }

        return state;
    }

    private BusMessage TakeLocked(string queue, BusMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var state = State(queue);
        if (!state.Locked.Remove(message.MessageId, out var locked))
        {
            throw new InvalidOperationException($"Message '{message.MessageId}' is not locked on queue '{queue}' (lock lost or already settled).");
        }

        return locked;
    }

    private sealed class QueueState
    {
        public LinkedList<BusMessage> Active { get; } = new();
        public Dictionary<string, BusMessage> Locked { get; } = new(StringComparer.Ordinal);
        public List<BusMessage> DeadLetters { get; } = new();
    }
}
