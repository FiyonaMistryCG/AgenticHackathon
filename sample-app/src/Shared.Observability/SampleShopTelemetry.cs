using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace SampleShop.Observability;

public sealed class TelemetryOptions
{
    public const string SectionName = "Telemetry";

    /// <summary>Directory for <c>{service}.traces.jsonl</c> and <c>{service}.logs.jsonl</c>. No network exporter is used.</summary>
    public string OutputDirectory { get; set; } = "telemetry";

    public static TelemetryOptions From(IConfiguration configuration)
    {
        var options = new TelemetryOptions();
        configuration.GetSection(SectionName).Bind(options);
        return options;
    }

    public string TracesPath(string serviceName) => Path.Combine(OutputDirectory, $"{serviceName}.traces.jsonl");

    public string LogsPath(string serviceName) => Path.Combine(OutputDirectory, $"{serviceName}.logs.jsonl");
}

public static class SampleShopTelemetry
{
    /// <summary>All SampleShop activity sources share this prefix.</summary>
    public const string SourceWildcard = "SampleShop.*";

    /// <summary>
    /// Wires OpenTelemetry tracing and logging for one service, exporting to local JSON Lines files.
    /// <paramref name="configureTracing"/> lets hosts add instrumentation (e.g. ASP.NET Core).
    /// </summary>
    public static IServiceCollection AddSampleShopTelemetry(
        this IServiceCollection services,
        string serviceName,
        TelemetryOptions options,
        Action<TracerProviderBuilder>? configureTracing = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(serviceName);
        ArgumentNullException.ThrowIfNull(options);

        services.AddOpenTelemetry()
            .ConfigureResource(r => r.AddService(serviceName, serviceVersion: "1.0.0"))
            .WithTracing(tracing =>
            {
                tracing
                    .SetSampler(new AlwaysOnSampler())
                    .AddSource(SourceWildcard)
                    .AddHttpClientInstrumentation(o => o.RecordException = true)
                    .AddProcessor(new SimpleActivityExportProcessor(new SpanJsonLinesExporter(options.TracesPath(serviceName), serviceName)));
                configureTracing?.Invoke(tracing);
            });

        services.AddLogging(logging => logging.AddOpenTelemetry(o =>
        {
            o.IncludeFormattedMessage = true;
            o.IncludeScopes = false;
            o.ParseStateValues = true;
            o.SetResourceBuilder(ResourceBuilder.CreateDefault().AddService(serviceName, serviceVersion: "1.0.0"));
            o.AddProcessor(new SimpleLogRecordExportProcessor(new LogJsonLinesExporter(options.LogsPath(serviceName), serviceName)));
        }));

        return services;
    }
}
