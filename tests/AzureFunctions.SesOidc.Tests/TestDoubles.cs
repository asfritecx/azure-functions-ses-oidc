using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Text;
using Azure.Core;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Logging;

namespace AzureFunctions.SesOidc.Tests;

internal static class TestData
{
    public const string AppId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    public const string AllowedRecipient = "alerts@example.com";

    public static SesSettings Settings() => new(
        RoleArn: "arn:aws:iam::123456789012:role/azure-ses-sender",
        Audience: $"api://{AppId}",
        Region: "ap-southeast-1",
        FromAddress: "donotreply@example.com",
        AllowedRecipients: new HashSet<string>([AllowedRecipient, "operations@example.com"],
            StringComparer.OrdinalIgnoreCase),
        ManagedIdentityClientId: null);
}

/// <summary>Records calls and returns or throws whatever the test configures.</summary>
internal sealed class FakeEmailSender : IEmailSender
{
    public Func<Task<string>> Behaviour { get; set; } = () => Task.FromResult("test-message-id");
    public List<(string To, string Subject, string Text)> Calls { get; } = [];

    public Task<string> SendAsync(string to, string subject, string text, CancellationToken ct)
    {
        Calls.Add((to, subject, text));
        return Behaviour();
    }
}

/// <summary>Records each token request and then fails, so no network call is made.</summary>
internal sealed class RecordingCredential(Exception failure) : TokenCredential
{
    public ConcurrentQueue<TokenRequestContext> Requests { get; } = new();

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        Requests.Enqueue(requestContext);
        throw failure;
    }

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        Requests.Enqueue(requestContext);
        return ValueTask.FromException<AccessToken>(failure);
    }
}

internal sealed record LogEntry(LogLevel Level, string Message, IReadOnlyDictionary<string, object?> Values);

internal sealed class ListLogger<T> : ILogger<T>
{
    public List<LogEntry> Entries { get; } = [];

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        var values = state is IEnumerable<KeyValuePair<string, object?>> pairs
            ? pairs.ToDictionary(p => p.Key, p => p.Value)
            : new Dictionary<string, object?>();
        Entries.Add(new LogEntry(logLevel, formatter(state, exception), values));
    }
}

internal sealed class FakeFunctionContext : FunctionContext
{
    public override string InvocationId => "test-invocation";
    public override string FunctionId => "test-function";
    public override TraceContext TraceContext => throw new NotSupportedException();
    public override BindingContext BindingContext => throw new NotSupportedException();
    public override RetryContext RetryContext => throw new NotSupportedException();
    public override IServiceProvider InstanceServices { get; set; } = null!;
    public override FunctionDefinition FunctionDefinition => throw new NotSupportedException();
    public override IDictionary<object, object> Items { get; set; } = new Dictionary<object, object>();
    public override IInvocationFeatures Features => throw new NotSupportedException();
}

internal sealed class FakeHttpRequestData : HttpRequestData
{
    public FakeHttpRequestData(byte[] body, string? contentType) : base(new FakeFunctionContext())
    {
        Body = new MemoryStream(body);
        // The worker copies incoming headers without validation, so do the same here.
        if (contentType is not null)
            Headers.TryAddWithoutValidation("Content-Type", contentType);
    }

    public static FakeHttpRequestData Json(string json, string? contentType = "application/json") =>
        new(Encoding.UTF8.GetBytes(json), contentType);

    public override Stream Body { get; }
    public override HttpHeadersCollection Headers { get; } = new();
    public override IReadOnlyCollection<IHttpCookie> Cookies { get; } = [];
    public override Uri Url { get; } = new("https://localhost/api/email");
    public override IEnumerable<ClaimsIdentity> Identities { get; } = [];
    public override string Method => "POST";

    public override HttpResponseData CreateResponse() => new FakeHttpResponseData(FunctionContext);
}

internal sealed class FakeHttpResponseData(FunctionContext context) : HttpResponseData(context)
{
    public override HttpStatusCode StatusCode { get; set; }
    public override HttpHeadersCollection Headers { get; set; } = new();
    public override Stream Body { get; set; } = new MemoryStream();
    public override HttpCookies Cookies => throw new NotSupportedException();

    public string ReadBody()
    {
        Body.Position = 0;
        return new StreamReader(Body, Encoding.UTF8).ReadToEnd();
    }
}
