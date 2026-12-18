namespace DotNetCertAuthSample.Agent;

public sealed record AgentIdentityContext(
    string AgentAppId,
    string IdentityHeader,
    IAgentTokenClient TokenClient
);
