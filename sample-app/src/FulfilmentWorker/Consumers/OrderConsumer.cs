using SampleShop.Contracts;
using SampleShop.FulfilmentWorker.Dependencies;
using SampleShop.Messaging;

namespace SampleShop.FulfilmentWorker.Consumers;

/// <summary>
/// Handles <see cref="OrderPlaced"/> messages: reserve inventory, then charge payment.
/// Contract violations are dead-lettered immediately (redelivery cannot fix them);
/// dependency failures throw so the message is abandoned and retried by the broker.
/// </summary>
public sealed class OrderConsumer
{
    private readonly InventoryApiClient _inventory;
    private readonly PaymentGatewayClient _payments;
    private readonly ILogger<OrderConsumer> _logger;

    public OrderConsumer(InventoryApiClient inventory, PaymentGatewayClient payments, ILogger<OrderConsumer> logger)
    {
        _inventory = inventory;
        _payments = payments;
        _logger = logger;
    }

    public async Task<MessageDisposition> HandleAsync(BusMessage message, CancellationToken cancellationToken)
    {
        OrderPlaced order;
        try
        {
            order = ContractSerializer.DeserializeOrderPlaced(message.Body);
        }
        catch (ContractViolationException ex)
        {
            _logger.LogError(ex, "Message {MessageId} violates the OrderPlaced v1 contract", message.MessageId);
            return MessageDisposition.DeadLetter(DeadLetterReasons.DeserializationFailed, ex.Message);
        }

        try
        {
            await _inventory.ReserveAsync(order, cancellationToken).ConfigureAwait(false);
            await _payments.ChargeAsync(order, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogError(ex, "Fulfilment of order {OrderId} failed on delivery {DeliveryCount}", order.OrderId, message.DeliveryCount);
            throw;
        }

        _logger.LogInformation("Order {OrderId} fulfilled", order.OrderId);
        return MessageDisposition.Complete;
    }
}
