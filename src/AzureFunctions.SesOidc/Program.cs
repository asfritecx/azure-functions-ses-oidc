using Azure.Core;
using Azure.Identity;
using AzureFunctions.SesOidc;
using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = FunctionsApplication.CreateBuilder(args);
var settings = SesSettings.FromConfiguration(builder.Configuration);

builder.Services.AddSingleton(settings);
builder.Services.AddSingleton<TokenCredential>(_ =>
    new ManagedIdentityCredential(
        settings.ManagedIdentityClientId is { } id
            ? ManagedIdentityId.FromUserAssignedClientId(id)
            : ManagedIdentityId.SystemAssigned));
builder.Services.AddSingleton<IEmailSender, SesEmailSender>();

builder.Build().Run();
