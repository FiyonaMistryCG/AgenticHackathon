using System.Globalization;
using System.Text;
using System.Text.Json;

namespace SampleShop.Observability;

/// <summary>Append-only UTF-8 JSON Lines writer shared by the span and log exporters.</summary>
internal sealed class JsonLinesFile : IDisposable
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };
    private readonly object _gate = new();
    private StreamWriter? _writer;

    public JsonLinesFile(string path)
    {
        Path = System.IO.Path.GetFullPath(path);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
    }

    public string Path { get; }

    public void WriteAll(IEnumerable<object> records)
    {
        lock (_gate)
        {
            _writer ??= new StreamWriter(new FileStream(Path, FileMode.Append, FileAccess.Write, FileShare.Read), new UTF8Encoding(false))
            {
                NewLine = "\n",
            };
            foreach (var record in records)
            {
                _writer.WriteLine(JsonSerializer.Serialize(record, Json));
            }

            _writer.Flush();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _writer?.Dispose();
            _writer = null;
        }
    }

    /// <summary>UTC ISO 8601 with microsecond precision and a trailing Z (parses in Python and pydantic).</summary>
    public static string Timestamp(DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);
}
