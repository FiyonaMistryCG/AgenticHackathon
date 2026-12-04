using System.Diagnostics;

namespace SampleShop.Messaging;

public static class MessagingTelemetry
{
    public const string SourceName = "SampleShop.Messaging";

    public static readonly ActivitySource Source = new(SourceName, "1.0.0");

    /// <summary>Extracts the producer's W3C trace context from message application properties.</summary>
    public static ActivityContext? ExtractParent(BusMessage message)
    {
        if (TryGet(message, MessageProperties.TraceParent, out var traceParent) ||
            TryGet(message, MessageProperties.DiagnosticId, out traceParent))
        {
            message.ApplicationProperties.TryGetValue(MessageProperties.TraceState, out var traceState);
            if (ActivityContext.TryParse(traceParent, traceState, isRemote: true, out var context))
            {
                return context;
            }
        }

        return null;
    }

    private static bool TryGet(BusMessage message, string key, out string value)
    {
        if (message.ApplicationProperties.TryGetValue(key, out var raw) && !string.IsNullOrWhiteSpace(raw))
        {
            value = raw;
            return true;
        }

        value = string.Empty;
        return false;
    }
}
