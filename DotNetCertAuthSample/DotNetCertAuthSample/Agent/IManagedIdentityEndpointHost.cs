using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace DotNetCertAuthSample.Agent;

public interface IManagedIdentityEndpointHost
{
    Task<IManagedIdentityEndpoint> StartAsync(
        Func<
            ManagedIdentityTokenRequest,
            CancellationToken,
            Task<ManagedIdentityTokenResult>
        > handleTokenRequestAsync,
        CancellationToken cancellationToken
    );
}

public interface IManagedIdentityEndpoint : IAsyncDisposable
{
    int Port { get; }
}

// serves the App Service managed identity protocol on the host's loopback only; Docker Desktop
// forwards host.docker.internal to it, so nothing on the network can reach it
public sealed class KestrelManagedIdentityEndpointHost : IManagedIdentityEndpointHost
{
    public const string TokenPath = "/msi/token";
    public const string IdentityHeaderName = "X-IDENTITY-HEADER";
    private static readonly TimeSpan GracefulStopTimeout = TimeSpan.FromSeconds(2);

    public async Task<IManagedIdentityEndpoint> StartAsync(
        Func<
            ManagedIdentityTokenRequest,
            CancellationToken,
            Task<ManagedIdentityTokenResult>
        > handleTokenRequestAsync,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(handleTokenRequestAsync);

        // an empty builder reads no appsettings.json or environment variables, so a Kestrel
        // endpoint configured for the developer's own app can't add a second, public listener
        WebApplicationBuilder endpointBuilder = WebApplication.CreateEmptyBuilder(
            new WebApplicationOptions()
        );
        endpointBuilder.WebHost.UseKestrelCore();
        endpointBuilder.WebHost.ConfigureKestrel(kestrelOptions =>
            kestrelOptions.Listen(IPAddress.Loopback, 0)
        );
        endpointBuilder.Services.AddRoutingCore();
        // the default console lifetime handles Ctrl+C itself and would swallow the second Ctrl+C
        // the spawn command relies on to force-quit
        endpointBuilder.Services.AddSingleton<IHostLifetime, CommandOwnedHostLifetime>();

        WebApplication endpointApplication = endpointBuilder.Build();
        endpointApplication.MapGet(
            TokenPath,
            async (HttpContext httpContext) =>
            {
                ManagedIdentityTokenRequest tokenRequest = new ManagedIdentityTokenRequest(
                    httpContext.Request.Headers[IdentityHeaderName].FirstOrDefault(),
                    httpContext.Request.Query["api-version"].FirstOrDefault(),
                    httpContext.Request.Query["resource"].FirstOrDefault()
                );
                ManagedIdentityTokenResult tokenResult = await handleTokenRequestAsync(
                    tokenRequest,
                    httpContext.RequestAborted
                );
                httpContext.Response.StatusCode = tokenResult.StatusCode;
                await httpContext.Response.WriteAsJsonAsync(
                    tokenResult.Body,
                    tokenResult.Body.GetType(),
                    cancellationToken: httpContext.RequestAborted
                );
            }
        );

        try
        {
            await endpointApplication.StartAsync(cancellationToken);

            IServerAddressesFeature? serverAddresses = endpointApplication
                .Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>();
            string listeningAddress =
                serverAddresses?.Addresses.FirstOrDefault()
                ?? throw new InvalidOperationException(
                    "The managed identity endpoint started without a listening address."
                );
            return new KestrelManagedIdentityEndpoint(
                endpointApplication,
                new Uri(listeningAddress).Port
            );
        }
        catch
        {
            await endpointApplication.DisposeAsync();
            throw;
        }
    }

    private sealed class CommandOwnedHostLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }
    }

    private sealed class KestrelManagedIdentityEndpoint(
        WebApplication endpointApplication,
        int port
    ) : IManagedIdentityEndpoint
    {
        public int Port
        {
            get { return port; }
        }

        public async ValueTask DisposeAsync()
        {
            // a token request stuck on a slow or offline Entra must not hold up the rest of
            // teardown for Kestrel's default 30 second graceful shutdown
            using CancellationTokenSource stopTimeout = new CancellationTokenSource(
                GracefulStopTimeout
            );
            await endpointApplication.StopAsync(stopTimeout.Token);
            await endpointApplication.DisposeAsync();
        }
    }
}
