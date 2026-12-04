using OpenTelemetry.Trace;
using SampleShop.Observability;
using SampleShop.OrderService;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOrderService();
builder.Services.AddSampleShopTelemetry(
    OrderServiceSetup.ServiceName,
    TelemetryOptions.From(builder.Configuration),
    tracing => tracing.AddAspNetCoreInstrumentation(o => o.RecordException = true));

var app = builder.Build();
app.MapOrderEndpoints();
app.Run();

/// <summary>Exposed for test hosts.</summary>
public partial class Program;
