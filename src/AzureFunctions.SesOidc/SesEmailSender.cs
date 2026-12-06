using Amazon;
using Amazon.Runtime;
using Amazon.SecurityToken;
using Amazon.SecurityToken.Model;
using Amazon.SimpleEmailV2;
using Amazon.SimpleEmailV2.Model;
using Azure.Core;

namespace AzureFunctions.SesOidc;

public sealed class SesEmailSender(TokenCredential credential, SesSettings settings) : IEmailSender
{
    public async Task<string> SendAsync(
        string to, string subject, string text, CancellationToken ct)
    {
        if (!settings.AllowedRecipients.Contains(to))
            throw new InvalidOperationException("Recipient is not permitted.");

        var region = RegionEndpoint.GetBySystemName(settings.Region);
        var token = await credential.GetTokenAsync(
            new TokenRequestContext([$"{settings.Audience}/.default"]), ct);

        // STS uses the bearer token, not an existing AWS access key.
        using var sts = new AmazonSecurityTokenServiceClient(
            new AnonymousAWSCredentials(),
            new AmazonSecurityTokenServiceConfig
            {
                RegionEndpoint = region,
                IgnoreConfiguredEndpointUrls = true
            });

        var assumed = await sts.AssumeRoleWithWebIdentityAsync(
            new AssumeRoleWithWebIdentityRequest
            {
                RoleArn = settings.RoleArn,
                RoleSessionName = "azure-ses-sender",
                WebIdentityToken = token.Token,
                DurationSeconds = 900
            }, ct);

        var session = new SessionAWSCredentials(
            assumed.Credentials.AccessKeyId,
            assumed.Credentials.SecretAccessKey,
            assumed.Credentials.SessionToken);

        // A fresh STS session per request is intentional for this low-volume sample.
        using var ses = new AmazonSimpleEmailServiceV2Client(session,
            new AmazonSimpleEmailServiceV2Config
            {
                RegionEndpoint = region,
                IgnoreConfiguredEndpointUrls = true,
                // SendEmail is not idempotent. Avoid SDK retries after ambiguous failures.
                MaxErrorRetry = 0
            });

        var response = await ses.SendEmailAsync(new SendEmailRequest
        {
            FromEmailAddress = settings.FromAddress,
            Destination = new Destination { ToAddresses = [to] },
            Content = new EmailContent
            {
                Simple = new Message
                {
                    Subject = new Content { Data = subject, Charset = "UTF-8" },
                    Body = new Body { Text = new Content { Data = text, Charset = "UTF-8" } }
                }
            }
        }, ct);

        return response.MessageId;
    }
}
