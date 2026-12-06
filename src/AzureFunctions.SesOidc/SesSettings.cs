using System.Net.Mail;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

namespace AzureFunctions.SesOidc;

public sealed partial record SesSettings(
    string RoleArn,
    string Audience,
    string Region,
    string FromAddress,
    IReadOnlySet<string> AllowedRecipients,
    string? ManagedIdentityClientId)
{
    public static SesSettings FromConfiguration(IConfiguration configuration)
    {
        string Required(string key) =>
            configuration[key] is { } value && !string.IsNullOrWhiteSpace(value)
                ? value.Trim()
                : throw new InvalidOperationException($"Missing setting: {key}");

        var roleArn = Required("SES_ROLE_ARN");
        var audience = Required("SES_AUDIENCE");
        var region = Required("SES_REGION");
        var from = Required("SES_FROM_ADDRESS");
        var recipients = Required("SES_ALLOWED_RECIPIENTS")
            .Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var clientId = configuration["SES_MANAGED_IDENTITY_CLIENT_ID"]?.Trim();

        if (!roleArn.StartsWith("arn:aws:iam::", StringComparison.Ordinal) ||
            !roleArn.Contains(":role/", StringComparison.Ordinal))
            throw new InvalidOperationException("SES_ROLE_ARN must identify an AWS IAM role.");
        if (!RegionPattern().IsMatch(region))
            throw new InvalidOperationException("SES_REGION must be an AWS Region code such as ap-southeast-1.");
        if (!audience.StartsWith("api://", StringComparison.Ordinal) ||
            !Guid.TryParse(audience[6..], out _))
            throw new InvalidOperationException("SES_AUDIENCE must be api://<application-id>.");
        if (!IsSimpleAddress(from) || recipients.Count == 0 || recipients.Any(r => !IsSimpleAddress(r)))
            throw new InvalidOperationException("Configure a valid sender and nonempty recipient allowlist.");
        if (!string.IsNullOrEmpty(clientId) && !Guid.TryParse(clientId, out _))
            throw new InvalidOperationException("SES_MANAGED_IDENTITY_CLIENT_ID must be a GUID.");

        return new(roleArn, audience, region, from, recipients,
            string.IsNullOrEmpty(clientId) ? null : clientId);
    }

    // An unknown Region code would otherwise fail later as a DNS error on every send.
    [GeneratedRegex(@"\A[a-z]{2}(-[a-z0-9]+)+-[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex RegionPattern();

    public static bool IsSimpleAddress(string? value) =>
        value is { Length: > 0 and <= 254 } &&
        value.All(c => c > 32 && c < 127) &&
        MailAddress.TryCreate(value, out var address) &&
        string.Equals(value, address.Address, StringComparison.Ordinal);
}
