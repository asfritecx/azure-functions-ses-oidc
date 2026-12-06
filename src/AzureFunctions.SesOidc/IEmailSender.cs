namespace AzureFunctions.SesOidc;

/// <summary>Sends one plain-text email to an allowlisted recipient.</summary>
public interface IEmailSender
{
    /// <summary>Sends the message and returns the provider's message ID.</summary>
    Task<string> SendAsync(string to, string subject, string text, CancellationToken ct);
}
