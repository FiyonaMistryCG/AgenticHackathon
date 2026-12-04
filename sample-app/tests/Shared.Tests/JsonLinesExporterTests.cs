using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SampleShop.Messaging;
using SampleShop.Observability;

namespace SampleShop.Shared.Tests;

public sealed class JsonLinesExporterTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sampleshop-telemetry-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public async Task Spans_and_logs_are_written_in_the_kit_shape_and_correlate()
    {
        var options = new TelemetryOptions { OutputDirectory = _dir };
        var services = new ServiceCollection();
        services.AddSampleShopTelemetry("TestService", options);
        ActivityTraceId traceId;

        await using (var provider = services.BuildServiceProvider())
        {
            // Resolving the TracerProvider starts tracing (normally done by the host).
            _ = provider.GetRequiredService<OpenTelemetry.Trace.TracerProvider>();
            var logger = provider.GetRequiredService<ILogger<JsonLinesExporterTests>>();
            var bus = new InMemoryMessageBus(new InMemoryMessageBusOptions { MaxDeliveryCount = 1 });

            using (var root = MessagingTelemetry.Source.StartActivity("scenario"))
            {
                Assert.NotNull(root);
                traceId = root!.TraceId;
                await bus.PublishAsync("orders", new OutgoingMessage("msg-1", "{}"));
            }

            await MessagePump.ProcessOneAsync(bus, "orders", (m, _) =>
            {
                try
                {
                    throw new InvalidOperationException("simulated failure");
                }
                catch (InvalidOperationException ex)
                {
                    logger.LogError(ex, "Handler failed for {MessageId}", m.MessageId);
                    throw;
                }
            });
        }

        var spans = ReadLines(options.TracesPath("TestService")).Where(s => s.GetProperty("trace_id").GetString() == traceId.ToHexString()).ToList();
        Assert.Equal(3, spans.Count); // scenario, publish, process
        foreach (var span in spans)
        {
            Assert.Equal("TestService", span.GetProperty("service").GetString());
            Assert.Matches("^[0-9a-f]{16}$", span.GetProperty("span_id").GetString()!);
            Assert.EndsWith("Z", span.GetProperty("start").GetString(), StringComparison.Ordinal);
        }

        var process = Assert.Single(spans, s => s.GetProperty("operation").GetString() == "orders process");
        Assert.Equal("ERROR", process.GetProperty("status").GetString());
        Assert.Contains("simulated failure", process.GetProperty("status_description").GetString(), StringComparison.Ordinal);

        var log = Assert.Single(ReadLines(options.LogsPath("TestService")), l => l.GetProperty("trace_id").GetString() == traceId.ToHexString());
        Assert.Equal(process.GetProperty("span_id").GetString(), log.GetProperty("span_id").GetString());
        Assert.Equal("Error", log.GetProperty("level").GetString());
        Assert.Equal("System.InvalidOperationException", log.GetProperty("exception_type").GetString());
        Assert.Equal("Handler failed for msg-1", log.GetProperty("message").GetString());
        Assert.Contains(log.GetProperty("stack").EnumerateArray(), f => f.GetString()!.StartsWith("at ", StringComparison.Ordinal));
        Assert.Equal(typeof(JsonLinesExporterTests).FullName, log.GetProperty("component").GetString());
    }

    private static IEnumerable<JsonElement> ReadLines(string path) =>
        File.ReadAllLines(path).Where(l => l.Length > 0).Select(l => JsonDocument.Parse(l).RootElement.Clone()).ToList();
}
