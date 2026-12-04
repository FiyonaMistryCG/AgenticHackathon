using System.Globalization;
using System.Text.Json.Serialization;
using OpenTelemetry;
using OpenTelemetry.Logs;

namespace SampleShop.Observability;

/// <summary>
/// One line per log record, in the kit's <c>LogEntry</c> shape
/// (<c>src/incident_to_fix/models.py</c>): id, ts, service, component, level, message,
/// exception_type, stack, trace_id, span_id.
/// </summary>
public sealed class LogJsonLinesExporter : BaseExporter<LogRecord>
{
    private readonly JsonLinesFile _file;
    private readonly string _serviceName;
    private long _sequence;

    public LogJsonLinesExporter(string path, string serviceName)
    {
        _file = new JsonLinesFile(path);
        _serviceName = serviceName;
    }

    public string FilePath => _file.Path;

    public override ExportResult Export(in Batch<LogRecord> batch)
    {
        var records = new List<object>();
        foreach (var record in batch)
        {
            var seq = Interlocked.Increment(ref _sequence);
            var ex = record.Exception;
            records.Add(new LogRecordLine(
                Id: string.Create(CultureInfo.InvariantCulture, $"{_serviceName}-log-{seq:D6}"),
                Ts: JsonLinesFile.Timestamp(record.Timestamp),
                Service: _serviceName,
                Component: record.CategoryName ?? _serviceName,
                Level: record.LogLevel.ToString(),
                Message: record.FormattedMessage ?? record.Body ?? string.Empty,
                ExceptionType: ex?.GetType().FullName,
                Stack: StackFrames(ex),
                TraceId: record.TraceId == default ? null : record.TraceId.ToHexString(),
                SpanId: record.SpanId == default ? null : record.SpanId.ToHexString()));
        }

        _file.WriteAll(records);
        return ExportResult.Success;
    }

    protected override bool OnShutdown(int timeoutMilliseconds)
    {
        _file.Dispose();
        return true;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _file.Dispose();
        base.Dispose(disposing);
    }

    /// <summary>Stack frames ("at Namespace.Type.Method(...) in File.cs:line N"), innermost exception last.</summary>
    internal static IReadOnlyList<string> StackFrames(Exception? ex)
    {
        var frames = new List<string>();
        for (var current = ex; current is not null; current = current.InnerException)
        {
            if (current.StackTrace is null) continue;
            foreach (var line in current.StackTrace.Split('\n'))
            {
                var trimmed = line.Trim();
                if (trimmed.Length > 0) frames.Add(trimmed);
            }
        }

        return frames;
    }
}

internal sealed record LogRecordLine(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("ts")] string Ts,
    [property: JsonPropertyName("service")] string Service,
    [property: JsonPropertyName("component")] string Component,
    [property: JsonPropertyName("level")] string Level,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("exception_type")] string? ExceptionType,
    [property: JsonPropertyName("stack")] IReadOnlyList<string> Stack,
    [property: JsonPropertyName("trace_id")] string? TraceId,
    [property: JsonPropertyName("span_id")] string? SpanId);
