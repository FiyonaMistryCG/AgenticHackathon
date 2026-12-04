using System.Diagnostics;
using SampleShop.Contracts;
using SampleShop.Messaging;
using SampleShop.OrderService.Pricing;

namespace SampleShop.OrderService.Orders;

public sealed class OrderValidationException : Exception
{
    public OrderValidationException(IReadOnlyDictionary<string, string[]> errors)
        : base("Order request is invalid.") => Errors = errors;

    public IReadOnlyDictionary<string, string[]> Errors { get; }
}

/// <summary>Prices an order and publishes <see cref="OrderPlaced"/> to the <c>orders</c> queue.</summary>
public sealed class OrderPlacementService
{
    public const string OrdersQueue = "orders";
    public const string ActivitySourceName = "SampleShop.OrderService";
    private static readonly ActivitySource Source = new(ActivitySourceName, "1.0.0");

    private readonly Catalog _catalog;
    private readonly DiscountCalculator _discounts;
    private readonly IMessageBus _bus;
    private readonly IOrderIdGenerator _ids;
    private readonly TimeProvider _clock;
    private readonly ILogger<OrderPlacementService> _logger;

    public OrderPlacementService(
        Catalog catalog,
        DiscountCalculator discounts,
        IMessageBus bus,
        IOrderIdGenerator ids,
        TimeProvider clock,
        ILogger<OrderPlacementService> logger)
    {
        _catalog = catalog;
        _discounts = discounts;
        _bus = bus;
        _ids = ids;
        _clock = clock;
        _logger = logger;
    }

    public async Task<OrderPlaced> PlaceOrderAsync(CreateOrderRequest request, CancellationToken cancellationToken = default)
    {
        using var activity = Source.StartActivity("PlaceOrder");
        var (lines, subtotal) = Validate(request);

        var discount = _discounts.CalculateDiscount(subtotal, request.CouponCode);
        var order = new OrderPlaced
        {
            OrderId = _ids.Next(),
            CustomerId = request.CustomerId!,
            Items = lines,
            CouponCode = string.IsNullOrWhiteSpace(request.CouponCode) ? null : request.CouponCode.Trim(),
            TotalAmount = subtotal - discount,
            Currency = string.IsNullOrWhiteSpace(request.Currency) ? "EUR" : request.Currency,
            PlacedAt = _clock.GetUtcNow(),
        };
        activity?.SetTag("order.id", order.OrderId);
        activity?.SetTag("order.line_count", order.Items.Count);

        await _bus.PublishAsync(
            OrdersQueue,
            new OutgoingMessage(
                MessageId: $"msg-{order.OrderId}",
                Body: ContractSerializer.Serialize(order),
                CorrelationId: order.OrderId,
                ApplicationProperties: new Dictionary<string, string>
                {
                    [MessageProperties.MessageType] = OrderPlaced.MessageType,
                    [MessageProperties.ContractVersion] = OrderPlaced.ContractVersion,
                }),
            cancellationToken).ConfigureAwait(false);

        _logger.LogInformation(
            "Order {OrderId} placed with {LineCount} line(s), total {TotalAmount} {Currency}",
            order.OrderId, order.Items.Count, order.TotalAmount, order.Currency);
        return order;
    }

    private (IReadOnlyList<OrderLine> Lines, decimal Subtotal) Validate(CreateOrderRequest request)
    {
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(request.CustomerId))
        {
            errors["customerId"] = ["customerId is required."];
        }

        if (request.Currency is { Length: > 0 } currency && (currency.Length != 3 || !currency.All(char.IsAsciiLetterUpper)))
        {
            errors["currency"] = ["currency must be a three-letter upper-case ISO 4217 code."];
        }

        var lines = new List<OrderLine>();
        decimal subtotal = 0m;
        if (request.Items is null || request.Items.Count == 0)
        {
            errors["items"] = ["At least one item is required."];
        }
        else
        {
            for (var i = 0; i < request.Items.Count; i++)
            {
                var item = request.Items[i];
                if (string.IsNullOrWhiteSpace(item.Sku) || !_catalog.TryGetUnitPrice(item.Sku, out var unitPrice))
                {
                    errors[$"items[{i}].sku"] = [$"Unknown sku '{item.Sku}'."];
                    continue;
                }

                if (item.Quantity < 1)
                {
                    errors[$"items[{i}].quantity"] = ["quantity must be >= 1."];
                    continue;
                }

                lines.Add(new OrderLine { Sku = item.Sku, Quantity = item.Quantity });
                subtotal += unitPrice * item.Quantity;
            }
        }

        if (errors.Count > 0)
        {
            _logger.LogWarning("Rejected order request with {ErrorCount} validation error(s)", errors.Count);
            throw new OrderValidationException(errors);
        }

        return (lines, subtotal);
    }
}
