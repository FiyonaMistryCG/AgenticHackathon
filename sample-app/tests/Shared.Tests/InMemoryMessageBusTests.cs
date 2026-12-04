using System.Diagnostics;
using SampleShop.Messaging;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace SampleShop.Shared.Tests;

public class InMemoryMessageBusTests
{
    private const string Queue = "orders";

    private static OutgoingMessage Message(string id = "msg-1") => new(id, "{}", CorrelationId: "ord-000001");

    [Fact]
    public async Task Publish_stamps_w3c_trace_context_and_correlation_id()
    {
        using var listener = ActivityTestListener.Start();
        var bus = new InMemoryMessageBus();
        using var root = new Activity("test-root").Start();

        await bus.PublishAsync(Queue, Message());
        var received = await bus.ReceiveAsync(Queue);

        Assert.NotNull(received);
        var traceParent = received!.ApplicationProperties[MessageProperties.TraceParent];
        Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$", traceParent);
        Assert.Contains(root.TraceId.ToHexString(), traceParent, StringComparison.Ordinal);
        Assert.Equal(traceParent, received.ApplicationProperties[MessageProperties.DiagnosticId]);
        Assert.Equal("ord-000001", received.ApplicationProperties[MessageProperties.CorrelationId]);
    }

    [Fact]
    public async Task Receive_increments_delivery_count_and_complete_removes_message()
    {
        var bus = new InMemoryMessageBus();
        await bus.PublishAsync(Queue, Message());

        var first = await bus.ReceiveAsync(Queue);
        Assert.Equal(1, first!.DeliveryCount);
        await bus.AbandonAsync(Queue, first);

        var second = await bus.ReceiveAsync(Queue);
        Assert.Equal(2, second!.DeliveryCount);
        await bus.CompleteAsync(Queue, second);

        Assert.Equal(0, bus.ActiveCount(Queue));
        Assert.Empty(await bus.PeekDeadLettersAsync(Queue));
    }

    [Fact]
    public async Task Abandon_past_max_delivery_count_dead_letters_with_broker_reason()
    {
        var bus = new InMemoryMessageBus(new InMemoryMessageBusOptions { MaxDeliveryCount = 3 });
        await bus.PublishAsync(Queue, Message());

        for (var i = 0; i < 3; i++)
        {
            var m = await bus.ReceiveAsync(Queue);
            await bus.AbandonAsync(Queue, m!);
        }

        Assert.Null(await bus.ReceiveAsync(Queue));
        var dead = Assert.Single(await bus.PeekDeadLettersAsync(Queue));
        Assert.Equal(DeadLetterReasons.MaxDeliveryCountExceeded, dead.DeadLetterReason);
        Assert.Equal(3, dead.DeliveryCount);
        Assert.NotNull(dead.DeadLetterErrorDescription);
    }

    [Fact]
    public async Task Explicit_dead_letter_keeps_reason_description_and_properties()
    {
        using var listener = ActivityTestListener.Start();
        var bus = new InMemoryMessageBus();
        using (new Activity("test-root").Start())
        {
            await bus.PublishAsync(Queue, Message());
        }

        var m = await bus.ReceiveAsync(Queue);
        await bus.DeadLetterAsync(Queue, m!, DeadLetterReasons.DeserializationFailed, "bad body");

        var dead = Assert.Single(await bus.PeekDeadLettersAsync(Queue));
        Assert.Equal(DeadLetterReasons.DeserializationFailed, dead.DeadLetterReason);
        Assert.Equal("bad body", dead.DeadLetterErrorDescription);
        Assert.True(dead.ApplicationProperties.ContainsKey(MessageProperties.TraceParent));
    }

    [Fact]
    public async Task Peek_dead_letters_is_read_only()
    {
        var bus = new InMemoryMessageBus();
        await bus.PublishAsync(Queue, Message());
        var m = await bus.ReceiveAsync(Queue);
        await bus.DeadLetterAsync(Queue, m!, "Reason", null);

        var first = await bus.PeekDeadLettersAsync(Queue);
        var second = await bus.PeekDeadLettersAsync(Queue);
        Assert.Equal(first, second);
        Assert.Single(second);
    }

    [Fact]
    public async Task Settling_an_unlocked_message_throws()
    {
        var bus = new InMemoryMessageBus();
        await bus.PublishAsync(Queue, Message());
        var m = await bus.ReceiveAsync(Queue);
        await bus.CompleteAsync(Queue, m!);
        await Assert.ThrowsAsync<InvalidOperationException>(() => bus.CompleteAsync(Queue, m!));
    }

    [Fact]
    public async Task Pump_parents_consumer_span_to_producer_and_abandons_on_exception()
    {
        using var listener = ActivityTestListener.Start();
        var bus = new InMemoryMessageBus(new InMemoryMessageBusOptions { MaxDeliveryCount = 2 });
        ActivityTraceId producerTrace;
        using (var root = new Activity("test-root").Start())
        {
            producerTrace = root.TraceId;
            await bus.PublishAsync(Queue, Message());
        }

        var handled = await MessagePump.DrainAsync(bus, Queue, (_, _) => throw new InvalidOperationException("boom"));

        Assert.Equal(2, handled);
        var consumerSpans = listener.Stopped.Where(a => a.Kind == ActivityKind.Consumer && a.TraceId == producerTrace).ToList();
        Assert.Equal(2, consumerSpans.Count);
        Assert.All(consumerSpans, s => Assert.Equal(ActivityStatusCode.Error, s.Status));
        var dead = Assert.Single(await bus.PeekDeadLettersAsync(Queue));
        Assert.Equal(DeadLetterReasons.MaxDeliveryCountExceeded, dead.DeadLetterReason);
    }
}

/// <summary>Samples every SampleShop activity so spans are created without an OpenTelemetry provider.</summary>
internal sealed class ActivityTestListener : IDisposable
{
    private readonly ActivityListener _listener;
    private readonly List<Activity> _stopped = new();

    private ActivityTestListener()
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = s => s.Name.StartsWith("SampleShop.", StringComparison.Ordinal),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = a => { lock (_stopped) _stopped.Add(a); },
        };
        ActivitySource.AddActivityListener(_listener);
    }

    public IReadOnlyList<Activity> Stopped
    {
        get { lock (_stopped) return _stopped.ToArray(); }
    }

    public static ActivityTestListener Start() => new();

    public void Dispose() => _listener.Dispose();
}
