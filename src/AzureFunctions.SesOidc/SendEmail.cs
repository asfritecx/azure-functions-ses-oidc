using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization;
using Amazon.Runtime;
using Azure.Identity;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Logging;

namespace AzureFunctions.SesOidc;

public sealed class SendEmail(IEmailSender sender, SesSettings settings, ILogger<SendEmail> logger)
{
    private const int MaxBodyBytes = 16 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 8
    };

    [Function(nameof(SendEmail))]
    public async Task<HttpResponseData> Run(
        [HttpTrigger(AuthorizationLevel.Function, "post", Route = "email")] HttpRequestData req,
        CancellationToken ct)
    {
        if (!req.Headers.TryGetValues("Content-Type", out var types) ||
            !MediaTypeHeaderValue.TryParse(types.FirstOrDefault(), out var type) ||
            !string.Equals(type.MediaType, "application/json", StringComparison.OrdinalIgnoreCase))
            return await Respond(req, HttpStatusCode.UnsupportedMediaType, new { error = "Use application/json." }, ct);

        EmailRequest? input;
        try
        {
            // Bound reads even if Content-Length is absent or misleading.
            var bytes = new byte[MaxBodyBytes + 1];
            var read = 0;
            while (read < bytes.Length)
            {
                var count = await req.Body.ReadAsync(bytes.AsMemory(read), ct);
                if (count == 0) break;
                read += count;
            }
            if (read > MaxBodyBytes)
                return await Respond(req, HttpStatusCode.RequestEntityTooLarge, new { error = "Request too large." }, ct);
            input = JsonSerializer.Deserialize<EmailRequest>(bytes.AsSpan(0, read), JsonOptions);
        }
        catch (JsonException)
        {
            return await Respond(req, HttpStatusCode.BadRequest, new { error = "Invalid JSON." }, ct);
        }

        if (input is null || !SesSettings.IsSimpleAddress(input.To) ||
            string.IsNullOrWhiteSpace(input.Subject) || input.Subject.Length > 200 ||
            input.Subject.Any(char.IsControl) ||
            string.IsNullOrWhiteSpace(input.Text) || input.Text.Length > 4000)
            return await Respond(req, HttpStatusCode.BadRequest,
                new { error = "Supply one recipient, a subject (1-200 characters), and text (1-4000 characters)." }, ct);

        if (!settings.AllowedRecipients.Contains(input.To!))
            return await Respond(req, HttpStatusCode.Forbidden, new { error = "Recipient not permitted." }, ct);

        try
        {
            var messageId = await sender.SendAsync(input.To!, input.Subject, input.Text, ct);
            logger.LogInformation("SES accepted an email request.");
            return await Respond(req, HttpStatusCode.Accepted,
                new { status = "accepted", messageId }, ct);
        }
        catch (AuthenticationFailedException ex)
        {
            // Log only the type: Azure.Identity messages can include endpoint, tenant and application details.
            logger.LogWarning("Managed identity token acquisition failed. Exception type: {Type}.", ex.GetType().Name);
            return await Respond(req, HttpStatusCode.BadGateway, new { error = "Email service unavailable." }, ct);
        }
        catch (AmazonServiceException ex)
        {
            // Do not log raw exception text, message bodies, addresses, or credentials.
            // ErrorCode (for example AccessDenied or InvalidIdentityToken) and RequestId are safe to log
            // and identify the failing STS or SES check.
            logger.LogWarning(
                "AWS request failed. Service exception type: {Type}; error code: {ErrorCode}; status: {Status}; request ID: {RequestId}.",
                ex.GetType().Name, ex.ErrorCode, (int)ex.StatusCode, ex.RequestId);
            return await Respond(req, HttpStatusCode.BadGateway, new { error = "Email service request failed." }, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogWarning("Email request failed. Exception type: {Type}.", ex.GetType().Name);
            return await Respond(req, HttpStatusCode.BadGateway, new { error = "Email service request failed." }, ct);
        }
    }

    private static async Task<HttpResponseData> Respond(
        HttpRequestData req, HttpStatusCode status, object payload, CancellationToken ct)
    {
        var response = req.CreateResponse(status);
        response.Headers.Add("Content-Type", "application/json; charset=utf-8");
        response.Headers.Add("Cache-Control", "no-store");
        await JsonSerializer.SerializeAsync(response.Body, payload, payload.GetType(), JsonOptions, ct);
        return response;
    }

    private sealed record EmailRequest(string? To, string? Subject, string? Text);
}
