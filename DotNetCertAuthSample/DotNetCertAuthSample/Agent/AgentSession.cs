using System.Security.Cryptography.X509Certificates;

namespace DotNetCertAuthSample.Agent;

public sealed record AgentSession(
    Guid SpawnId,
    string ContainerName,
    string Image,
    string BlueprintAppId,
    string BlueprintObjectId,
    string AgentAppId,
    string TenantId,
    string GraphUsername,
    Guid BlueprintKeyId,
    string IdentityEndpoint,
    X509Certificate2 BlueprintCertificate,
    IManagedIdentityEndpoint ManagedIdentityEndpoint
);

// each *Error is null when that cleanup step succeeded
public sealed record AgentTeardownResult(
    string ContainerName,
    string? ContainerRemovalError,
    Guid BlueprintKeyId,
    string? BlueprintCertificateRemovalError,
    bool WasBlueprintKeyAlreadyRemoved,
    string CertificateThumbprint,
    string? RevocationError
)
{
    public bool IsFullyCleanedUp
    {
        get
        {
            return ContainerRemovalError is null
                && BlueprintCertificateRemovalError is null
                && RevocationError is null;
        }
    }
}

public sealed record AgentRetrySettings(int CredentialVerificationAttempts, TimeSpan RetryDelay)
{
    // Entra usually accepts a new key within seconds; two minutes covers a slow tenant
    public static readonly AgentRetrySettings Default = new AgentRetrySettings(
        24,
        TimeSpan.FromSeconds(5)
    );
}
