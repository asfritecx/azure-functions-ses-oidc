using System.Net;
using Azure.Identity;

namespace AzureFunctions.SesOidc.Tests;

public sealed class SesEmailSenderTests
{
    [Fact]
    public async Task Requests_a_token_for_the_dedicated_audience_default_scope()
    {
        var credential = new RecordingCredential(new AuthenticationFailedException("stop before AWS"));
        var sender = new SesEmailSender(credential, TestData.Settings());

        await Assert.ThrowsAsync<AuthenticationFailedException>(
            () => sender.SendAsync(TestData.AllowedRecipient, "s", "t", CancellationToken.None));

        var request = Assert.Single(credential.Requests);
        Assert.Equal([$"api://{TestData.AppId}/.default"], request.Scopes);
    }

    [Fact]
    public async Task Rejects_a_recipient_outside_the_allowlist_before_requesting_a_token()
    {
        var credential = new RecordingCredential(new AuthenticationFailedException("not expected"));
        var sender = new SesEmailSender(credential, TestData.Settings());

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => sender.SendAsync("someone@other.com", "s", "t", CancellationToken.None));

        Assert.Empty(credential.Requests);
    }

    [Fact]
    public async Task Function_returns_502_when_no_managed_identity_is_available()
    {
        // Mirrors a local run: the real sender cannot acquire a managed identity token.
        var credential = new RecordingCredential(new CredentialUnavailableException("no managed identity"));
        var logger = new ListLogger<SendEmail>();
        var function = new SendEmail(new SesEmailSender(credential, TestData.Settings()), TestData.Settings(), logger);
        var request = FakeHttpRequestData.Json(
            """{"to":"alerts@example.com","subject":"OIDC federation test","text":"Hello"}""");

        var response = (FakeHttpResponseData)await function.Run(request, CancellationToken.None);

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Contains("Email service unavailable.", response.ReadBody());
        Assert.Single(credential.Requests);
    }
}
