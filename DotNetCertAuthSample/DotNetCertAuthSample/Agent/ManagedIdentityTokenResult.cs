using System.Text.Json.Serialization;

namespace DotNetCertAuthSample.Agent;

public sealed record ManagedIdentityTokenResult(int StatusCode, object Body);

public sealed record ManagedIdentityAccessTokenBody(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("expires_on")] string ExpiresOn,
    [property: JsonPropertyName("resource")] string Resource,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("client_id")] string ClientId
);

public sealed record ManagedIdentityErrorBody(
    [property: JsonPropertyName("error")] string Error,
    [property: JsonPropertyName("error_description")] string ErrorDescription
);
