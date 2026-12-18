namespace DotNetCertAuthSample.Agent;

public sealed record AgentAccessToken(string AccessToken, DateTimeOffset ExpiresOn);
