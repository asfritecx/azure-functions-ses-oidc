using System.Net;
using System.Text.Json;
using Amazon.Runtime;
using Amazon.SecurityToken.Model;
using Azure.Identity;

namespace AzureFunctions.SesOidc.Tests;

public sealed class SendEmailTests
{
    private const string ValidBody =
        """{"to":"alerts@example.com","subject":"OIDC federation test","text":"Hello from Azure Functions!"}""";

    private readonly FakeEmailSender _sender = new();
    private readonly ListLogger<SendEmail> _logger = new();

    private async Task<FakeHttpResponseData> Run(FakeHttpRequestData request, CancellationToken ct = default)
    {
        var function = new SendEmail(_sender, TestData.Settings(), _logger);
        return (FakeHttpResponseData)await function.Run(request, ct);
    }

    private static string Error(FakeHttpResponseData response) =>
        JsonDocument.Parse(response.ReadBody()).RootElement.GetProperty("error").GetString()!;

    [Fact]
    public async Task Valid_request_returns_202_with_message_id()
    {
        var response = await Run(FakeHttpRequestData.Json(ValidBody));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        using var json = JsonDocument.Parse(response.ReadBody());
        Assert.Equal("accepted", json.RootElement.GetProperty("status").GetString());
        Assert.Equal("test-message-id", json.RootElement.GetProperty("messageId").GetString());
        Assert.Equal("no-store", Assert.Single(response.Headers.GetValues("Cache-Control")));
        Assert.Equal(("alerts@example.com", "OIDC federation test", "Hello from Azure Functions!"), Assert.Single(_sender.Calls));
    }

    [Theory]
    [InlineData("application/json; charset=utf-8")]
    [InlineData("Application/JSON")]
    public async Task Json_media_type_with_parameters_or_any_case_is_accepted(string contentType)
    {
        var response = await Run(FakeHttpRequestData.Json(ValidBody, contentType));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
    }

    [Fact]
    public async Task Recipient_allowlist_match_ignores_case()
    {
        var body = ValidBody.Replace("alerts@example.com", "ALERTS@example.com");

        var response = await Run(FakeHttpRequestData.Json(body));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("not a media type")]
    public async Task Missing_or_wrong_content_type_returns_415(string? contentType)
    {
        var response = await Run(FakeHttpRequestData.Json(ValidBody, contentType));

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
        Assert.Empty(_sender.Calls);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("""{"to":"alerts@example.com","subject":"s"}""")]
    [InlineData("""{"to":"alerts@example.com","text":"t"}""")]
    [InlineData("""{"subject":"s","text":"t"}""")]
    [InlineData("""{"to":"alerts@example.com","subject":" ","text":"t"}""")]
    [InlineData("""{"to":"Alerts <alerts@example.com>","subject":"s","text":"t"}""")]
    [InlineData("""{"to":"alerts@example.com\r\nBcc: other@example.com","subject":"s","text":"t"}""")]
    [InlineData("""{"to":"alerts@example.com","subject":"line1\nline2","text":"t"}""")]
    [InlineData("""{"to":"alerts@example.com","subject":"s","text":"t","from":"ceo@example.com"}""")]
    [InlineData("""{"to":"alerts@example.com","subject":"s","text":"t","html":"<b>x</b>"}""")]
    [InlineData("""{"to":["alerts@example.com"],"subject":"s","text":"t"}""")]
    public async Task Malformed_or_incomplete_request_returns_400(string body)
    {
        var response = await Run(FakeHttpRequestData.Json(body));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(_sender.Calls);
    }

    [Theory]
    [InlineData(201, 1)]
    [InlineData(1, 4001)]
    public async Task Oversized_subject_or_text_returns_400(int subjectLength, int textLength)
    {
        var body = JsonSerializer.Serialize(new
        {
            to = "alerts@example.com",
            subject = new string('s', subjectLength),
            text = new string('t', textLength)
        });

        var response = await Run(FakeHttpRequestData.Json(body));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Body_over_16_KiB_returns_413()
    {
        var body = $$"""{"to":"alerts@example.com","subject":"s","text":"{{new string('t', 16 * 1024)}}"}""";

        var response = await Run(FakeHttpRequestData.Json(body));

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Empty(_sender.Calls);
    }

    [Fact]
    public async Task Recipient_outside_allowlist_returns_403()
    {
        var body = ValidBody.Replace("alerts@example.com", "someone@other.com");

        var response = await Run(FakeHttpRequestData.Json(body));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(_sender.Calls);
    }

    [Fact]
    public async Task Sts_rejection_returns_502_and_logs_error_code_and_request_id()
    {
        _sender.Behaviour = () => throw new InvalidIdentityTokenException(
            "Secret detail that must not be logged", ErrorType.Sender, "InvalidIdentityToken",
            "req-123", HttpStatusCode.BadRequest);

        var response = await Run(FakeHttpRequestData.Json(ValidBody));

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("Email service request failed.", Error(response));
        var entry = Assert.Single(_logger.Entries);
        Assert.Equal("InvalidIdentityToken", entry.Values["ErrorCode"]);
        Assert.Equal("req-123", entry.Values["RequestId"]);
        Assert.Equal(400, entry.Values["Status"]);
        Assert.DoesNotContain("Secret detail", entry.Message);
        Assert.DoesNotContain("alerts@example.com", entry.Message);
    }

    [Fact]
    public async Task Managed_identity_failure_returns_502_without_logging_exception_text()
    {
        _sender.Behaviour = () => throw new CredentialUnavailableException("Secret detail that must not be logged");

        var response = await Run(FakeHttpRequestData.Json(ValidBody));

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal("Email service unavailable.", Error(response));
        var entry = Assert.Single(_logger.Entries);
        Assert.Equal(nameof(CredentialUnavailableException), entry.Values["Type"]);
        Assert.DoesNotContain("Secret detail", entry.Message);
    }

    [Fact]
    public async Task Unexpected_failure_returns_502()
    {
        _sender.Behaviour = () => throw new HttpRequestException("Secret detail that must not be logged");

        var response = await Run(FakeHttpRequestData.Json(ValidBody));

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.DoesNotContain("Secret detail", response.ReadBody());
        Assert.DoesNotContain("Secret detail", Assert.Single(_logger.Entries).Message);
    }

    [Fact]
    public async Task Host_cancellation_is_not_turned_into_a_response()
    {
        using var cts = new CancellationTokenSource();
        _sender.Behaviour = () =>
        {
            cts.Cancel();
            throw new OperationCanceledException(cts.Token);
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Run(FakeHttpRequestData.Json(ValidBody), cts.Token));
    }
}
