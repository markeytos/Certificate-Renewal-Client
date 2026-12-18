namespace DotNetCertAuthSample.Agent;

public sealed record DockerContainerRequest(
    string ContainerName,
    string Image,
    IReadOnlyDictionary<string, string> EnvironmentVariables,
    IReadOnlyDictionary<string, string> Labels
);
