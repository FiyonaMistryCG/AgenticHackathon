using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Serialization;
using OpenTelemetry;

namespace SampleShop.Observability;

/// <summary>
/// One line per finished span, in the kit's <c>Span</c> shape
/// (<c>src/incident_to_fix/models.py</c>): trace_id, span_id, parent_span_id, service,
/// operation, start, end, status (OK|ERROR|UNSET), status_description, attributes.
/// </summary>
public sealed class SpanJsonLinesExporter : BaseExporter<Activity>
{
    private readonly JsonLinesFile _file;
    private readonly string _serviceName;

    public SpanJsonLinesExporter(string path, string serviceName)
    {
        _file = new JsonLinesFile(path);
        _serviceName = serviceName;
    }

    public string FilePath => _file.Path;

    public override ExportResult Export(in Batch<Activity> batch)
    {
        var records = new List<object>();
        foreach (var activity in batch)
        {
            records.Add(ToRecord(activity, _serviceName));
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

    internal static SpanRecord ToRecord(Activity activity, string serviceName)
    {
        var attributes = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var tag in activity.TagObjects)
        {
            if (tag.Value is null) continue;
            attributes[tag.Key] = Convert.ToString(tag.Value, CultureInfo.InvariantCulture) ?? string.Empty;
        }

        attributes["span.kind"] = activity.Kind.ToString().ToLowerInvariant();

        return new SpanRecord(
            TraceId: activity.TraceId.ToHexString(),
            SpanId: activity.SpanId.ToHexString(),
            ParentSpanId: activity.ParentSpanId == default ? null : activity.ParentSpanId.ToHexString(),
            Service: serviceName,
            Operation: activity.DisplayName,
            Start: JsonLinesFile.Timestamp(activity.StartTimeUtc),
            End: JsonLinesFile.Timestamp(activity.StartTimeUtc + activity.Duration),
            Status: activity.Status switch
            {
                ActivityStatusCode.Error => "ERROR",
                ActivityStatusCode.Ok => "OK",
                _ => "UNSET",
            },
            StatusDescription: string.IsNullOrEmpty(activity.StatusDescription) ? null : activity.StatusDescription,
            Attributes: attributes);
    }
}

internal sealed record SpanRecord(
    [property: JsonPropertyName("trace_id")] string TraceId,
    [property: JsonPropertyName("span_id")] string SpanId,
    [property: JsonPropertyName("parent_span_id")] string? ParentSpanId,
    [property: JsonPropertyName("service")] string Service,
    [property: JsonPropertyName("operation")] string Operation,
    [property: JsonPropertyName("start")] string Start,
    [property: JsonPropertyName("end")] string End,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("status_description")] string? StatusDescription,
    [property: JsonPropertyName("attributes")] IReadOnlyDictionary<string, string> Attributes);
