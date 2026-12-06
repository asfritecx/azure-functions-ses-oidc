using Microsoft.Extensions.Configuration;

namespace AzureFunctions.SesOidc.Tests;

public sealed class SesSettingsTests
{
    private static Dictionary<string, string?> ValidValues() => new()
    {
        ["SES_ROLE_ARN"] = "arn:aws:iam::123456789012:role/azure-ses-sender",
        ["SES_AUDIENCE"] = $"api://{TestData.AppId}",
        ["SES_REGION"] = "ap-southeast-1",
        ["SES_FROM_ADDRESS"] = "donotreply@example.com",
        ["SES_ALLOWED_RECIPIENTS"] = " alerts@example.com, ,Operations@Example.com ",
        ["SES_MANAGED_IDENTITY_CLIENT_ID"] = ""
    };

    private static SesSettings Load(Dictionary<string, string?> values) =>
        SesSettings.FromConfiguration(new ConfigurationBuilder().AddInMemoryCollection(values).Build());

    [Fact]
    public void Valid_settings_are_parsed_and_normalised()
    {
        var settings = Load(ValidValues());

        Assert.Equal("ap-southeast-1", settings.Region);
        Assert.Equal($"api://{TestData.AppId}", settings.Audience);
        Assert.Equal(2, settings.AllowedRecipients.Count);
        Assert.Contains("ALERTS@EXAMPLE.COM", settings.AllowedRecipients);
        Assert.Contains("operations@example.com", settings.AllowedRecipients);
        Assert.Null(settings.ManagedIdentityClientId);
    }

    [Fact]
    public void User_assigned_client_id_is_kept()
    {
        var values = ValidValues();
        values["SES_MANAGED_IDENTITY_CLIENT_ID"] = " 99999999-8888-7777-6666-555555555555 ";

        Assert.Equal("99999999-8888-7777-6666-555555555555", Load(values).ManagedIdentityClientId);
    }

    [Theory]
    [InlineData("SES_ROLE_ARN")]
    [InlineData("SES_AUDIENCE")]
    [InlineData("SES_REGION")]
    [InlineData("SES_FROM_ADDRESS")]
    [InlineData("SES_ALLOWED_RECIPIENTS")]
    public void Missing_required_setting_names_the_key(string key)
    {
        var values = ValidValues();
        values[key] = " ";

        var error = Assert.Throws<InvalidOperationException>(() => Load(values));
        Assert.Contains(key, error.Message);
    }

    [Theory]
    [InlineData("SES_ROLE_ARN", "arn:aws:iam::123456789012:user/someone")]
    [InlineData("SES_ROLE_ARN", "azure-ses-sender")]
    [InlineData("SES_REGION", "ap-southeast1")]
    [InlineData("SES_REGION", "AP-SOUTHEAST-1")]
    [InlineData("SES_REGION", "southeast-1")]
    [InlineData("SES_AUDIENCE", TestData.AppId)]
    [InlineData("SES_AUDIENCE", "api://not-a-guid")]
    [InlineData("SES_AUDIENCE", "api://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/.default")]
    [InlineData("SES_FROM_ADDRESS", "Sender <donotreply@example.com>")]
    [InlineData("SES_ALLOWED_RECIPIENTS", "alerts@example.com,not-an-address")]
    [InlineData("SES_ALLOWED_RECIPIENTS", ",")]
    [InlineData("SES_MANAGED_IDENTITY_CLIENT_ID", "not-a-guid")]
    public void Invalid_setting_is_rejected(string key, string value)
    {
        var values = ValidValues();
        values[key] = value;

        Assert.Throws<InvalidOperationException>(() => Load(values));
    }

    [Theory]
    [InlineData("alerts@example.com", true)]
    [InlineData("first.last+tag@sub.example.com", true)]
    [InlineData("Alerts <alerts@example.com>", false)]
    [InlineData("alerts@example.com\r\nBcc: other@example.com", false)]
    [InlineData("alerts@example.com,other@example.com", false)]
    [InlineData("a b@example.com", false)]
    [InlineData("ålerts@example.com", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsSimpleAddress_accepts_only_bare_ascii_addresses(string? value, bool expected) =>
        Assert.Equal(expected, SesSettings.IsSimpleAddress(value));

    [Fact]
    public void IsSimpleAddress_rejects_addresses_over_254_characters() =>
        Assert.False(SesSettings.IsSimpleAddress(new string('a', 64) + "@" + new string('b', 186) + ".com"));
}
