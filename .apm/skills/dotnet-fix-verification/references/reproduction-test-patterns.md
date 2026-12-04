# Reproduction test patterns (xUnit, fictional code)

A reproduction test encodes the incident's trigger and asserts the correct behaviour. It must fail on the base commit for the reason stated in the RCA, and pass with the fix. All names below are invented.

## `code_defect`: the input that crashed

```csharp
public class AddressFormatterTests
{
    [Fact]
    public void Format_does_not_throw_when_second_address_line_is_missing()
    {
        var parcel = new Parcel(Id: "P-1", Line1: "Building A", Line2: null, City: "Sampletown");

        var label = new AddressFormatter().Format(parcel);

        Assert.Equal("Building A\nSampletown", label);
    }
}
```

Fix: a null check in `Format`. Nothing else.

## `message_contract_mismatch`: the producer's real payload

```csharp
public class InvoiceRequestedContractTests
{
    [Fact]
    public void Consumer_can_deserialise_the_payload_the_producer_sends()
    {
        var produced = JsonSerializer.Serialize(new Producer.InvoiceRequested("inv-1", AccountId: "acc-1"));

        var consumed = JsonSerializer.Deserialize<Consumer.InvoiceRequested>(produced, StrictOptions);

        Assert.Equal("acc-1", consumed!.AccountId);
    }
}
```

Serialise the producer's type and deserialise into the consumer's type with the consumer's real options. Fix: align the shared contract, or add a tolerant mapping on the consumer, whichever the RCA recommends.

## `configuration_error`: assert the shipped value

```csharp
public class CarrierSettingsTests
{
    [Fact]
    public void Production_quote_timeout_is_at_least_two_seconds()
    {
        var config = new ConfigurationBuilder()
            .AddJsonFile("appsettings.json")
            .AddJsonFile("appsettings.Production.json")
            .Build();

        var options = config.GetSection("CarrierQuotes").Get<CarrierQuoteOptions>()!;

        Assert.True(options.TimeoutMs >= 2000, $"TimeoutMs was {options.TimeoutMs}");
    }
}
```

Copy the settings files to the test output (`<None Update="..." CopyToOutputDirectory="PreserveNewest" />` is a code change in the test project, inside scope). Fix: the value.

## `dependency_failure`: a transient fault must be absorbed

```csharp
public class StockClientResilienceTests
{
    [Fact]
    public async Task Single_503_is_retried_and_succeeds()
    {
        var handler = new SequenceHandler(HttpStatusCode.ServiceUnavailable, HttpStatusCode.OK);
        var services = new ServiceCollection();
        services.AddStockClient(baseAddress: new Uri("https://stock.example.test"))
                .ConfigurePrimaryHttpMessageHandler(() => handler);

        var client = services.BuildServiceProvider().GetRequiredService<StockClient>();

        var result = await client.ReserveAsync("SKU-1", 1);

        Assert.True(result.Reserved);
        Assert.Equal(2, handler.Calls);
    }
}
```

Build the client through the real registration (`AddStockClient`), so the test fails when the retry policy is missing from setup. Fix: restore the policy in the setup class.

## `resource_exhaustion`: one shared handler, not one per call

```csharp
public class CarrierClientLifetimeTests
{
    [Fact]
    public async Task Repeated_calls_reuse_the_primary_handler()
    {
        var created = 0;
        var services = new ServiceCollection();
        services.AddCarrierClient()
                .ConfigurePrimaryHttpMessageHandler(() => { created++; return new OkHandler(); });
        var provider = services.BuildServiceProvider();

        for (var i = 0; i < 50; i++)
            await provider.GetRequiredService<ICarrierClient>().QuoteAsync("P-1");

        Assert.True(created <= 1, $"{created} handlers created");
    }
}
```

Socket exhaustion cannot be reproduced reliably in a unit test; the construction pattern can. Fix: use `IHttpClientFactory` / a typed client instead of `new HttpClient()` per message.

## Rules for all patterns

- Offline and deterministic: fake handlers, fixed clocks, no sleeps, no real endpoints (only reserved `.example`/`.test` hosts).
- One behaviour per test, named after the expected behaviour.
- Use fictional data, never values seen behind Mask_Tokens.
- Do not change existing tests.
