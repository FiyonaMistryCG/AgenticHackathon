using SampleShop.FulfilmentWorker;
using SampleShop.Observability;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddFulfilmentWorker(builder.Configuration);
builder.Services.AddHostedService<OrderQueueWorker>();
builder.Services.AddSampleShopTelemetry(FulfilmentWorkerSetup.ServiceName, TelemetryOptions.From(builder.Configuration));

builder.Build().Run();
