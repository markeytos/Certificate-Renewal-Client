namespace DotNetCertAuthSample.Agent;

// shared by spawn rollback and teardown so both tell the developer how to finish cleanup by hand
public static class AgentCleanupMessages
{
    public static string ContainerNotRemoved(string containerName, string reason)
    {
        return $"Could not remove container '{containerName}' ({reason}). Remove it with: "
            + $"docker rm --force {containerName}";
    }

    public static string BlueprintKeyNotRemoved(Guid blueprintKeyId, string reason)
    {
        return $"Could not remove certificate key '{blueprintKeyId}' from the agent identity "
            + $"blueprint ({reason}). Remove it from the blueprint's certificates in Entra ID.";
    }

    public static string CertificateNotRevoked(string certificateThumbprint, string reason)
    {
        return $"Could not revoke certificate '{certificateThumbprint}' ({reason}). Revoke it in "
            + "the EZCA portal.";
    }
}
