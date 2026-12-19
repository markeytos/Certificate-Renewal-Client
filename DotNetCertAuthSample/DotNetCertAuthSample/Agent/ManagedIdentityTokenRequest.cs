namespace DotNetCertAuthSample.Agent;

// the App Service managed identity protocol (api-version 2019-08-01) that IDENTITY_ENDPOINT serves
public sealed record ManagedIdentityTokenRequest(
    string? IdentityHeader,
    string? ApiVersion,
    string? Resource
);
