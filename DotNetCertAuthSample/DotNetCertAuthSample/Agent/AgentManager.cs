using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Logging;

namespace DotNetCertAuthSample.Agent;

public class AgentManager(
    IAgentGraphSignInService graphSignIn,
    IAgentCertificateAuthority certificateAuthority,
    IAgentBlueprintGraphService blueprintGraphService,
    IAgentTokenExchangeService tokenExchangeService,
    IManagedIdentityEndpointHost managedIdentityEndpointHost,
    IDockerService dockerService,
    IAgentConsole agentConsole,
    AgentRetrySettings retrySettings,
    ILogger logger
)
{
    public const string SupportedManagedIdentityApiVersion = "2019-08-01";
    public const string ContainerNamePrefix = "keytos-agent-";
    public const string AgentContainerLabel = "io.keytos.agent";
    public const string SpawnIdLabel = "io.keytos.agent.spawn-id";
    public const string GraphEndpoint = "https://graph.microsoft.com";
    public const string EntraAuthority = "https://login.microsoftonline.com";
    public const string TokenExchangeScope = "api://AzureADTokenExchange/.default";

    private const string CertificateTag = "keytos-agent";
    private const string ContainerHostName = "host.docker.internal";
    private const int IdentityHeaderByteLength = 32;
    private const int ContainerNameSuffixLength = 8;

    public async Task<AgentSession> SpawnAsync(
        AgentSpawnArgModel spawnArgs,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(spawnArgs);
        string? validationError = spawnArgs.Validate();
        if (validationError is not null)
        {
            throw new ArgumentException(validationError, nameof(spawnArgs));
        }

        string containerName = spawnArgs.ContainerName ?? GenerateContainerName();
        if (await dockerService.IsContainerNameInUseAsync(containerName, cancellationToken))
        {
            throw new AgentUserErrorException(
                $"A container named '{containerName}' already exists. Pick another --Name or "
                    + "remove that container first."
            );
        }
        Guid spawnId = Guid.NewGuid();

        string graphUsername = await graphSignIn.SignInAsync(cancellationToken);
        agentConsole.WriteInformation($"Signed in to Microsoft Graph as {graphUsername}.");
        string graphAccessToken = await graphSignIn.GetAccessTokenAsync(cancellationToken);

        // resolved before anything is created, so a mistyped or unreadable blueprint fails
        // cleanly instead of leaving an issued certificate to roll back
        string blueprintObjectId = await blueprintGraphService.ResolveBlueprintObjectIdAsync(
            GraphEndpoint,
            graphAccessToken,
            spawnArgs.BlueprintAppId,
            cancellationToken
        );

        // EZCA issuance can't be interrupted, so honor a stop that arrived before it
        cancellationToken.ThrowIfCancellationRequested();
        string hostName = $"{containerName}.{spawnArgs.Domain}";
        // not disposed here: the blueprint certificate signs with this key for the whole run
        RSA blueprintKey = RSA.Create(2048);
        X509Certificate2 issuedCertificate = await certificateAuthority.IssueCertificateAsync(
            spawnArgs.CaId,
            hostName,
            BuildCertificateSigningRequest(hostName, blueprintKey),
            spawnArgs.ValidityDays
        );

        Guid blueprintKeyId = Guid.NewGuid();
        X509Certificate2? blueprintCertificate = null;
        bool hasAttemptedBlueprintUpdate = false;
        IManagedIdentityEndpoint? managedIdentityEndpoint = null;
        bool hasAttemptedContainerStart = false;
        try
        {
            blueprintCertificate = issuedCertificate.CopyWithPrivateKey(blueprintKey);

            // set before the call: Graph may apply the PATCH even when the response never arrives
            hasAttemptedBlueprintUpdate = true;
            await blueprintGraphService.AddBlueprintCertificateAsync(
                GraphEndpoint,
                graphAccessToken,
                blueprintObjectId,
                blueprintKeyId,
                blueprintCertificate,
                $"{CertificateTag} {containerName}",
                cancellationToken
            );

            IAgentTokenClient agentTokenClient = tokenExchangeService.CreateAgentTokenClient(
                $"{EntraAuthority}/{spawnArgs.TenantId}",
                TokenExchangeScope,
                spawnArgs.BlueprintAppId,
                spawnArgs.AgentAppId,
                blueprintCertificate
            );
            await VerifyBlueprintCredentialAsync(agentTokenClient, cancellationToken);

            AgentIdentityContext identityContext = new AgentIdentityContext(
                spawnArgs.AgentAppId,
                GenerateIdentityHeader(),
                agentTokenClient
            );
            managedIdentityEndpoint = await managedIdentityEndpointHost.StartAsync(
                (tokenRequest, requestCancellationToken) =>
                    HandleManagedIdentityTokenRequestAsync(
                        identityContext,
                        tokenRequest,
                        requestCancellationToken
                    ),
                cancellationToken
            );

            string identityEndpoint =
                $"http://{ContainerHostName}:{managedIdentityEndpoint.Port}"
                + KestrelManagedIdentityEndpointHost.TokenPath;
            hasAttemptedContainerStart = true;
            await dockerService.RunDetachedContainerAsync(
                BuildContainerRequest(
                    spawnId,
                    containerName,
                    spawnArgs.Image,
                    identityEndpoint,
                    identityContext
                ),
                cancellationToken
            );

            return new AgentSession(
                spawnId,
                containerName,
                spawnArgs.Image,
                spawnArgs.BlueprintAppId,
                blueprintObjectId,
                spawnArgs.AgentAppId,
                spawnArgs.TenantId,
                graphUsername,
                blueprintKeyId,
                identityEndpoint,
                blueprintCertificate,
                managedIdentityEndpoint
            );
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Agent spawn failed; rolling back the partially created agent");
            if (hasAttemptedContainerStart)
            {
                string? containerRemovalError = await RemoveContainerAsync(spawnId);
                if (containerRemovalError is not null)
                {
                    agentConsole.WriteWarning(
                        AgentCleanupMessages.ContainerNotRemoved(
                            containerName,
                            containerRemovalError
                        )
                    );
                }
            }
            if (managedIdentityEndpoint is not null)
            {
                await StopManagedIdentityEndpointAsync(managedIdentityEndpoint);
            }
            if (hasAttemptedBlueprintUpdate)
            {
                BlueprintCertificateRemoval blueprintCertificateRemoval =
                    await RemoveBlueprintCertificateAsync(blueprintObjectId, blueprintKeyId);
                if (blueprintCertificateRemoval.Error is not null)
                {
                    agentConsole.WriteWarning(
                        AgentCleanupMessages.BlueprintKeyNotRemoved(
                            blueprintKeyId,
                            blueprintCertificateRemoval.Error
                        )
                    );
                }
            }
            string? revocationError = await RevokeCertificateAsync(issuedCertificate);
            if (revocationError is not null)
            {
                agentConsole.WriteWarning(
                    AgentCleanupMessages.CertificateNotRevoked(
                        issuedCertificate.Thumbprint,
                        revocationError
                    )
                );
            }
            blueprintCertificate?.Dispose();
            issuedCertificate.Dispose();
            throw;
        }
    }

    public async Task<ManagedIdentityTokenResult> HandleManagedIdentityTokenRequestAsync(
        AgentIdentityContext identityContext,
        ManagedIdentityTokenRequest tokenRequest,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(identityContext);
        ArgumentNullException.ThrowIfNull(tokenRequest);

        if (!IsIdentityHeaderValid(identityContext.IdentityHeader, tokenRequest.IdentityHeader))
        {
            return new ManagedIdentityTokenResult(
                401,
                new ManagedIdentityErrorBody(
                    "unauthorized",
                    $"The {KestrelManagedIdentityEndpointHost.IdentityHeaderName} header is missing or incorrect."
                )
            );
        }
        if (
            !string.Equals(
                tokenRequest.ApiVersion,
                SupportedManagedIdentityApiVersion,
                StringComparison.Ordinal
            )
        )
        {
            return new ManagedIdentityTokenResult(
                400,
                new ManagedIdentityErrorBody(
                    "invalid_request",
                    $"Only api-version {SupportedManagedIdentityApiVersion} is supported."
                )
            );
        }
        if (
            string.IsNullOrWhiteSpace(tokenRequest.Resource)
            || tokenRequest.Resource.Any(char.IsWhiteSpace)
        )
        {
            return new ManagedIdentityTokenResult(
                400,
                new ManagedIdentityErrorBody(
                    "invalid_request",
                    "The resource query parameter is required."
                )
            );
        }

        string scope = $"{tokenRequest.Resource.TrimEnd('/')}/.default";
        try
        {
            AgentAccessToken agentToken = await identityContext.TokenClient.AcquireAgentTokenAsync(
                scope,
                cancellationToken
            );
            return new ManagedIdentityTokenResult(
                200,
                new ManagedIdentityAccessTokenBody(
                    agentToken.AccessToken,
                    agentToken.ExpiresOn.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
                    tokenRequest.Resource,
                    "Bearer",
                    identityContext.AgentAppId
                )
            );
        }
        catch (AgentTokenExchangeException ex)
        {
            string sanitizedResource = SanitizeForLog(tokenRequest.Resource);
            logger.LogError(
                ex,
                "Agent token exchange failed for resource {Resource}",
                sanitizedResource
            );
            agentConsole.WriteWarning(
                $"The agent requested a token for '{sanitizedResource}' and Entra ID refused: "
                    + SanitizeForLog(DescribeFailure(ex))
            );
            return new ManagedIdentityTokenResult(
                400,
                new ManagedIdentityErrorBody(
                    "invalid_request",
                    "Entra ID did not issue a token for the agent identity. The reason is shown in "
                        + "the EZCACertManager agent-spawn output on the host."
                )
            );
        }
    }

    public async Task<AgentTeardownResult> TeardownAsync(AgentSession session)
    {
        ArgumentNullException.ThrowIfNull(session);

        // a closing Windows console may end the process mid-teardown, so the quick local steps
        // that stop the agent go first, ahead of the Graph and EZCA calls
        await StopManagedIdentityEndpointAsync(session.ManagedIdentityEndpoint);
        string? containerRemovalError = await RemoveContainerAsync(session.SpawnId);
        BlueprintCertificateRemoval blueprintCertificateRemoval =
            await RemoveBlueprintCertificateAsync(
                session.BlueprintObjectId,
                session.BlueprintKeyId
            );
        string? revocationError = await RevokeCertificateAsync(session.BlueprintCertificate);

        AgentTeardownResult teardown = new AgentTeardownResult(
            session.ContainerName,
            containerRemovalError,
            session.BlueprintKeyId,
            blueprintCertificateRemoval.Error,
            blueprintCertificateRemoval.WasAlreadyRemoved,
            session.BlueprintCertificate.Thumbprint,
            revocationError
        );
        session.BlueprintCertificate.Dispose();
        return teardown;
    }

    private static string BuildCertificateSigningRequest(string hostName, RSA blueprintKey)
    {
        CertificateRequest signingRequest = new CertificateRequest(
            new X500DistinguishedName($"CN={hostName}"),
            blueprintKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        SubjectAlternativeNameBuilder subjectAlternativeNames = new SubjectAlternativeNameBuilder();
        subjectAlternativeNames.AddDnsName(hostName);
        signingRequest.CertificateExtensions.Add(subjectAlternativeNames.Build());
        return signingRequest.CreateSigningRequestPem();
    }

    // fail here, where the developer is watching, rather than on their first token request
    // inside the container
    private async Task VerifyBlueprintCredentialAsync(
        IAgentTokenClient agentTokenClient,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                await agentTokenClient.VerifyBlueprintCredentialAsync(cancellationToken);
                return;
            }
            catch (AgentTokenExchangeException ex)
                when (ex.IsCredentialNotYetRecognized
                    && attempt < retrySettings.CredentialVerificationAttempts
                )
            {
                if (attempt == 1)
                {
                    agentConsole.WriteInformation(
                        "Waiting for Entra ID to accept the new blueprint certificate..."
                    );
                }
                await Task.Delay(retrySettings.RetryDelay, cancellationToken);
            }
            catch (AgentTokenExchangeException ex)
            {
                throw new AgentUserErrorException(
                    "Entra ID did not accept the new certificate for the agent identity blueprint: "
                        + DescribeFailure(ex),
                    ex
                );
            }
        }
    }

    private static string DescribeFailure(AgentTokenExchangeException ex)
    {
        return ex.InnerException?.Message ?? ex.Message;
    }

    private static DockerContainerRequest BuildContainerRequest(
        Guid spawnId,
        string containerName,
        string image,
        string identityEndpoint,
        AgentIdentityContext identityContext
    )
    {
        Dictionary<string, string> environmentVariables = new Dictionary<string, string>();
        environmentVariables["IDENTITY_ENDPOINT"] = identityEndpoint;
        environmentVariables["IDENTITY_HEADER"] = identityContext.IdentityHeader;

        Dictionary<string, string> labels = new Dictionary<string, string>();
        labels[AgentContainerLabel] = "true";
        labels[$"{AgentContainerLabel}.agent-app-id"] = identityContext.AgentAppId;
        labels[SpawnIdLabel] = spawnId.ToString();

        return new DockerContainerRequest(containerName, image, environmentVariables, labels);
    }

    private static bool IsIdentityHeaderValid(
        string expectedIdentityHeader,
        string? receivedIdentityHeader
    )
    {
        if (string.IsNullOrEmpty(receivedIdentityHeader))
        {
            return false;
        }
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(expectedIdentityHeader),
            Encoding.UTF8.GetBytes(receivedIdentityHeader)
        );
    }

    private static string GenerateIdentityHeader()
    {
        return Convert.ToHexString(RandomNumberGenerator.GetBytes(IdentityHeaderByteLength));
    }

    private static string GenerateContainerName()
    {
        return ContainerNamePrefix
            + RandomNumberGenerator.GetHexString(ContainerNameSuffixLength, lowercase: true);
    }

    // CR/LF in a value from the container or Entra would otherwise forge log lines
    private static string SanitizeForLog(string value)
    {
        return value.Replace('\r', ' ').Replace('\n', ' ');
    }

    // returns the failure reason, or null when the container is gone
    private async Task<string?> RemoveContainerAsync(Guid spawnId)
    {
        try
        {
            await dockerService.RemoveLabeledContainersAsync(
                SpawnIdLabel,
                spawnId.ToString(),
                CancellationToken.None
            );
            return null;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to remove agent container for spawn {SpawnId}", spawnId);
            return ex.Message;
        }
    }

    private async Task StopManagedIdentityEndpointAsync(
        IManagedIdentityEndpoint managedIdentityEndpoint
    )
    {
        try
        {
            await managedIdentityEndpoint.DisposeAsync();
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to stop the managed identity endpoint");
            agentConsole.WriteWarning(
                $"Could not stop the local managed identity endpoint: {ex.Message}"
            );
        }
    }

    private async Task<BlueprintCertificateRemoval> RemoveBlueprintCertificateAsync(
        string blueprintObjectId,
        Guid blueprintKeyId
    )
    {
        try
        {
            string graphAccessToken = await graphSignIn.GetAccessTokenAsync(CancellationToken.None);
            bool wasOnBlueprint = await blueprintGraphService.RemoveBlueprintCertificateAsync(
                GraphEndpoint,
                graphAccessToken,
                blueprintObjectId,
                blueprintKeyId,
                CancellationToken.None
            );
            return new BlueprintCertificateRemoval(null, !wasOnBlueprint);
        }
        catch (Exception ex)
        {
            logger.LogError(
                ex,
                "Failed to remove key {KeyId} from agent identity blueprint {BlueprintObjectId}",
                blueprintKeyId,
                blueprintObjectId
            );
            return new BlueprintCertificateRemoval(ex.Message, false);
        }
    }

    // returns the failure reason, or null when the certificate is revoked
    private async Task<string?> RevokeCertificateAsync(X509Certificate2 certificate)
    {
        try
        {
            await certificateAuthority.RevokeCertificateAsync(certificate);
            return null;
        }
        catch (Exception ex)
        {
            logger.LogError(
                ex,
                "Failed to revoke agent certificate {Thumbprint}",
                certificate.Thumbprint
            );
            return ex.Message;
        }
    }

    private sealed record BlueprintCertificateRemoval(string? Error, bool WasAlreadyRemoved);
}
