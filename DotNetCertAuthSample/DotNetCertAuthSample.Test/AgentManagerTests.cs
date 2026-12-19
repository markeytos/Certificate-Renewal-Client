using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Agent;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace DotNetCertAuthSample.Test;

public class AgentManagerTests : IDisposable
{
    private const string BlueprintAppId = "33333333-3333-3333-3333-333333333333";
    private const string BlueprintObjectId = "66666666-6666-6666-6666-666666666666";
    private const string AgentAppId = "44444444-4444-4444-4444-444444444444";
    private const string TenantId = "55555555-5555-5555-5555-555555555555";
    private const string GraphAccessToken = "graph-token";
    private const string GraphUsername = "developer@contoso.com";
    private const string IdentityHeader = "expected-identity-header";
    private const int EndpointPort = 49152;

    private readonly Mock<IAgentGraphSignInService> _graphSignIn = new();
    private readonly Mock<IAgentCertificateAuthority> _certificateAuthority = new();
    private readonly Mock<IAgentBlueprintGraphService> _blueprintGraphService = new();
    private readonly Mock<IAgentTokenExchangeService> _tokenExchangeService = new();
    private readonly Mock<IAgentTokenClient> _agentTokenClient = new();
    private readonly Mock<IManagedIdentityEndpointHost> _endpointHost = new();
    private readonly Mock<IManagedIdentityEndpoint> _managedIdentityEndpoint = new();
    private readonly Mock<IDockerService> _dockerService = new();
    private readonly Mock<IAgentConsole> _agentConsole = new();
    private readonly RSA _testCAKey = RSA.Create(2048);
    private readonly X509Certificate2 _testCA;
    private string? _issuedCertificateThumbprint;
    private string? _issuedHostName;
    private DockerContainerRequest? _startedContainer;
    private readonly List<string> _revokedThumbprints = [];
    private Func<
        ManagedIdentityTokenRequest,
        CancellationToken,
        Task<ManagedIdentityTokenResult>
    >? _registeredTokenHandler;

    public AgentManagerTests()
    {
        CertificateRequest testCARequest = new CertificateRequest(
            "CN=Agent Test CA",
            _testCAKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        testCARequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        _testCA = testCARequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30)
        );

        _graphSignIn
            .Setup(service => service.SignInAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(GraphUsername);
        _graphSignIn
            .Setup(service => service.GetAccessTokenAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(GraphAccessToken);
        _blueprintGraphService
            .Setup(service =>
                service.ResolveBlueprintObjectIdAsync(
                    AgentManager.GraphEndpoint,
                    GraphAccessToken,
                    BlueprintAppId,
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(BlueprintObjectId);
        _blueprintGraphService
            .Setup(service =>
                service.RemoveBlueprintCertificateAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<Guid>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(true);
        _certificateAuthority
            .Setup(authority =>
                authority.IssueCertificateAsync(
                    It.IsAny<string?>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<int>()
                )
            )
            .ReturnsAsync(
                (string? _, string hostName, string csrPem, int validityDays) =>
                {
                    CertificateRequest signingRequest = CertificateRequest.LoadSigningRequestPem(
                        csrPem,
                        HashAlgorithmName.SHA256,
                        CertificateRequestLoadOptions.Default,
                        RSASignaturePadding.Pkcs1
                    );
                    X509Certificate2 issuedCertificate = signingRequest.Create(
                        _testCA,
                        DateTimeOffset.UtcNow.AddMinutes(-5),
                        DateTimeOffset.UtcNow.AddDays(validityDays),
                        RandomNumberGenerator.GetBytes(16)
                    );
                    _issuedHostName = hostName;
                    _issuedCertificateThumbprint = issuedCertificate.Thumbprint;
                    return issuedCertificate;
                }
            );
        _certificateAuthority
            .Setup(authority => authority.RevokeCertificateAsync(It.IsAny<X509Certificate2>()))
            .Callback(
                (X509Certificate2 revokedCertificate) =>
                    _revokedThumbprints.Add(revokedCertificate.Thumbprint)
            )
            .Returns(Task.CompletedTask);
        _tokenExchangeService
            .Setup(service =>
                service.CreateAgentTokenClient(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<X509Certificate2>()
                )
            )
            .Returns(_agentTokenClient.Object);
        _managedIdentityEndpoint.Setup(endpoint => endpoint.Port).Returns(EndpointPort);
        _endpointHost
            .Setup(host =>
                host.StartAsync(
                    It.IsAny<
                        Func<
                            ManagedIdentityTokenRequest,
                            CancellationToken,
                            Task<ManagedIdentityTokenResult>
                        >
                    >(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback(
                (
                    Func<
                        ManagedIdentityTokenRequest,
                        CancellationToken,
                        Task<ManagedIdentityTokenResult>
                    > tokenHandler,
                    CancellationToken _
                ) =>
                {
                    _registeredTokenHandler = tokenHandler;
                }
            )
            .ReturnsAsync(_managedIdentityEndpoint.Object);
        _dockerService
            .Setup(service =>
                service.RunDetachedContainerAsync(
                    It.IsAny<DockerContainerRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback(
                (DockerContainerRequest containerRequest, CancellationToken _) =>
                {
                    _startedContainer = containerRequest;
                }
            )
            .Returns(Task.CompletedTask);
        _dockerService
            .Setup(service =>
                service.RemoveLabeledContainersAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(true);
    }

    public void Dispose()
    {
        _testCA.Dispose();
        _testCAKey.Dispose();
    }

    [Fact]
    public async Task SpawnAsync_ValidArgs_IssuesForContainerHostAndAddsKeyToBlueprint()
    {
        AgentManager manager = BuildManager();

        AgentSession session = await manager.SpawnAsync(
            SpawnArgs(containerName: "build-agent"),
            CancellationToken.None
        );

        Assert.Equal("build-agent.Aaron.DevAgent", _issuedHostName);
        Assert.True(session.BlueprintCertificate.HasPrivateKey);
        Assert.Equal(_issuedCertificateThumbprint, session.BlueprintCertificate.Thumbprint);
        Assert.Equal(GraphUsername, session.GraphUsername);
        _blueprintGraphService.Verify(
            service =>
                service.AddBlueprintCertificateAsync(
                    AgentManager.GraphEndpoint,
                    GraphAccessToken,
                    BlueprintObjectId,
                    session.BlueprintKeyId,
                    It.Is<X509Certificate2>(certificate =>
                        certificate.Thumbprint == _issuedCertificateThumbprint
                    ),
                    "keytos-agent build-agent",
                    It.IsAny<CancellationToken>()
                ),
            Times.Once()
        );
        await manager.TeardownAsync(session);
    }

    [Fact]
    public async Task SpawnAsync_ValidArgs_ExchangesTokensInTheBlueprintTenant()
    {
        AgentManager manager = BuildManager();

        AgentSession session = await manager.SpawnAsync(SpawnArgs(), CancellationToken.None);

        _tokenExchangeService.Verify(
            service =>
                service.CreateAgentTokenClient(
                    $"https://login.microsoftonline.com/{TenantId}",
                    "api://AzureADTokenExchange/.default",
                    BlueprintAppId,
                    AgentAppId,
                    It.IsAny<X509Certificate2>()
                ),
            Times.Once()
        );
        await manager.TeardownAsync(session);
    }

    [Fact]
    public async Task SpawnAsync_ValidArgs_StartsLabeledContainerPointingAtEndpoint()
    {
        AgentManager manager = BuildManager();

        AgentSession session = await manager.SpawnAsync(
            SpawnArgs(containerName: "build-agent"),
            CancellationToken.None
        );

        Assert.NotNull(_startedContainer);
        Assert.Equal("build-agent", _startedContainer.ContainerName);
        Assert.Equal(
            $"http://host.docker.internal:{EndpointPort}/msi/token",
            _startedContainer.EnvironmentVariables["IDENTITY_ENDPOINT"]
        );
        Assert.Equal(64, _startedContainer.EnvironmentVariables["IDENTITY_HEADER"].Length);
        Assert.Equal(
            session.SpawnId.ToString(),
            _startedContainer.Labels[AgentManager.SpawnIdLabel]
        );
        await manager.TeardownAsync(session);
    }

    [Fact]
    public async Task SpawnAsync_ContainerHeaderMatches_EndpointReturnsAgentToken()
    {
        _agentTokenClient
            .Setup(client =>
                client.AcquireAgentTokenAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())
            )
            .ReturnsAsync(
                new AgentAccessToken(
                    "agent-access-token",
                    DateTimeOffset.FromUnixTimeSeconds(1_900_000_000)
                )
            );
        AgentManager manager = BuildManager();
        AgentSession session = await manager.SpawnAsync(SpawnArgs(), CancellationToken.None);
        Assert.NotNull(_registeredTokenHandler);
        Assert.NotNull(_startedContainer);

        ManagedIdentityTokenResult tokenResult = await _registeredTokenHandler(
            new ManagedIdentityTokenRequest(
                _startedContainer.EnvironmentVariables["IDENTITY_HEADER"],
                AgentManager.SupportedManagedIdentityApiVersion,
                "https://vault.azure.net"
            ),
            CancellationToken.None
        );

        Assert.Equal(200, tokenResult.StatusCode);
        ManagedIdentityAccessTokenBody tokenBody = Assert.IsType<ManagedIdentityAccessTokenBody>(
            tokenResult.Body
        );
        Assert.Equal("agent-access-token", tokenBody.AccessToken);
        Assert.Equal("1900000000", tokenBody.ExpiresOn);
        Assert.Equal(AgentAppId, tokenBody.ClientId);
        await manager.TeardownAsync(session);
    }

    [Fact]
    public async Task SpawnAsync_ContainerNameInUse_ThrowsBeforeSigningIn()
    {
        _dockerService
            .Setup(service =>
                service.IsContainerNameInUseAsync("postgres", It.IsAny<CancellationToken>())
            )
            .ReturnsAsync(true);
        AgentManager manager = BuildManager();

        await Assert.ThrowsAsync<AgentUserErrorException>(() =>
            manager.SpawnAsync(SpawnArgs(containerName: "postgres"), CancellationToken.None)
        );

        _graphSignIn.Verify(
            service => service.SignInAsync(It.IsAny<CancellationToken>()),
            Times.Never()
        );
        Assert.Null(_issuedCertificateThumbprint);
    }

    [Fact]
    public async Task SpawnAsync_BlueprintNotFound_IssuesNothing()
    {
        _blueprintGraphService
            .Setup(service =>
                service.ResolveBlueprintObjectIdAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new AgentUserErrorException("No agent identity blueprint was found"));
        AgentManager manager = BuildManager();

        await Assert.ThrowsAsync<AgentUserErrorException>(() =>
            manager.SpawnAsync(SpawnArgs(), CancellationToken.None)
        );

        Assert.Null(_issuedCertificateThumbprint);
        _agentConsole.Verify(console => console.WriteWarning(It.IsAny<string>()), Times.Never());
    }

    [Fact]
    public async Task SpawnAsync_StopRequestedDuringSignIn_IssuesNothing()
    {
        using CancellationTokenSource stopRequested = new CancellationTokenSource();
        _graphSignIn
            .Setup(service => service.GetAccessTokenAsync(It.IsAny<CancellationToken>()))
            .Callback(() => stopRequested.Cancel())
            .ReturnsAsync(GraphAccessToken);
        AgentManager manager = BuildManager();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            manager.SpawnAsync(SpawnArgs(), stopRequested.Token)
        );

        Assert.Null(_issuedCertificateThumbprint);
    }

    [Fact]
    public async Task SpawnAsync_CertificateNotYetPropagated_RetriesUntilAccepted()
    {
        _agentTokenClient
            .SetupSequence(client =>
                client.VerifyBlueprintCredentialAsync(It.IsAny<CancellationToken>())
            )
            .ThrowsAsync(PropagationPendingException())
            .ThrowsAsync(PropagationPendingException())
            .Returns(Task.CompletedTask);
        AgentManager manager = BuildManager();

        AgentSession session = await manager.SpawnAsync(SpawnArgs(), CancellationToken.None);

        _agentTokenClient.Verify(
            client => client.VerifyBlueprintCredentialAsync(It.IsAny<CancellationToken>()),
            Times.Exactly(3)
        );
        await manager.TeardownAsync(session);
    }

    [Fact]
    public async Task SpawnAsync_CertificateNeverPropagates_RollsBackAndExplains()
    {
        _agentTokenClient
            .Setup(client => client.VerifyBlueprintCredentialAsync(It.IsAny<CancellationToken>()))
            .ThrowsAsync(PropagationPendingException());
        AgentManager manager = BuildManager();

        AgentUserErrorException spawnFailure = await Assert.ThrowsAsync<AgentUserErrorException>(
            () =>
                manager.SpawnAsync(SpawnArgs(), CancellationToken.None)
        );

        Assert.Contains("AADSTS700027", spawnFailure.Message);
        VerifyBlueprintKeyRemoved(Times.Once());
        VerifyCertificateRevoked(Times.Once());
    }

    [Fact]
    public async Task SpawnAsync_ContainerFailsToStart_RemovesOnlyThisSpawnsContainer()
    {
        _dockerService
            .Setup(service =>
                service.RunDetachedContainerAsync(
                    It.IsAny<DockerContainerRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback(
                (DockerContainerRequest containerRequest, CancellationToken _) =>
                {
                    _startedContainer = containerRequest;
                }
            )
            .ThrowsAsync(new AgentUserErrorException("image not found"));
        AgentManager manager = BuildManager();

        await Assert.ThrowsAsync<AgentUserErrorException>(() =>
            manager.SpawnAsync(SpawnArgs(), CancellationToken.None)
        );

        Assert.NotNull(_startedContainer);
        _dockerService.Verify(
            service =>
                service.RemoveLabeledContainersAsync(
                    AgentManager.SpawnIdLabel,
                    _startedContainer.Labels[AgentManager.SpawnIdLabel],
                    It.IsAny<CancellationToken>()
                ),
            Times.Once()
        );
        _managedIdentityEndpoint.Verify(endpoint => endpoint.DisposeAsync(), Times.Once());
        VerifyBlueprintKeyRemoved(Times.Once());
        VerifyCertificateRevoked(Times.Once());
    }

    [Fact]
    public async Task SpawnAsync_RollbackStepsFail_WarnsWithManualCleanup()
    {
        _dockerService
            .Setup(service =>
                service.RunDetachedContainerAsync(
                    It.IsAny<DockerContainerRequest>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new AgentUserErrorException("image not found"));
        _blueprintGraphService
            .Setup(service =>
                service.RemoveBlueprintCertificateAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<Guid>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new AgentUserErrorException("Graph unavailable"));
        _certificateAuthority
            .Setup(authority => authority.RevokeCertificateAsync(It.IsAny<X509Certificate2>()))
            .ThrowsAsync(new InvalidOperationException("revoke failed"));
        AgentManager manager = BuildManager();

        await Assert.ThrowsAsync<AgentUserErrorException>(() =>
            manager.SpawnAsync(SpawnArgs(), CancellationToken.None)
        );

        _agentConsole.Verify(
            console =>
                console.WriteWarning(
                    It.Is<string>(warning =>
                        warning.Contains("blueprint") && warning.Contains("Graph unavailable")
                    )
                ),
            Times.Once()
        );
        _agentConsole.Verify(
            console =>
                console.WriteWarning(
                    It.Is<string>(warning =>
                        warning.Contains("EZCA portal") && warning.Contains("revoke failed")
                    )
                ),
            Times.Once()
        );
    }

    [Fact]
    public async Task SpawnAsync_InvalidArgs_ThrowsBeforeAnything()
    {
        AgentManager manager = BuildManager();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            manager.SpawnAsync(SpawnArgs(containerName: "Bad_Name"), CancellationToken.None)
        );

        _dockerService.Verify(
            service =>
                service.IsContainerNameInUseAsync(
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                ),
            Times.Never()
        );
    }

    [Fact]
    public async Task TeardownAsync_AllStepsSucceed_InPriorityOrder()
    {
        AgentManager manager = BuildManager();
        AgentSession session = await manager.SpawnAsync(SpawnArgs(), CancellationToken.None);
        List<string> teardownSteps = [];
        _managedIdentityEndpoint
            .Setup(endpoint => endpoint.DisposeAsync())
            .Callback(() => teardownSteps.Add("endpoint"))
            .Returns(ValueTask.CompletedTask);
        _dockerService
            .Setup(service =>
                service.RemoveLabeledContainersAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback(() => teardownSteps.Add("container"))
            .ReturnsAsync(true);
        _blueprintGraphService
            .Setup(service =>
                service.RemoveBlueprintCertificateAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<Guid>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback(() => teardownSteps.Add("blueprint-key"))
            .ReturnsAsync(true);
        _certificateAuthority
            .Setup(authority => authority.RevokeCertificateAsync(It.IsAny<X509Certificate2>()))
            .Callback(() => teardownSteps.Add("revoke"))
            .Returns(Task.CompletedTask);

        AgentTeardownResult teardown = await manager.TeardownAsync(session);

        Assert.True(teardown.IsFullyCleanedUp);
        Assert.Equal(["endpoint", "container", "blueprint-key", "revoke"], teardownSteps);
    }

    [Fact]
    public async Task TeardownAsync_StepsFail_ReportsEachAndKeepsGoing()
    {
        AgentManager manager = BuildManager();
        AgentSession session = await manager.SpawnAsync(SpawnArgs(), CancellationToken.None);
        _dockerService
            .Setup(service =>
                service.RemoveLabeledContainersAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ThrowsAsync(new AgentUserErrorException("docker daemon not running"));
        _graphSignIn
            .Setup(service => service.GetAccessTokenAsync(It.IsAny<CancellationToken>()))
            .ThrowsAsync(new AgentUserErrorException("sign-in expired"));

        AgentTeardownResult teardown = await manager.TeardownAsync(session);

        Assert.Equal("docker daemon not running", teardown.ContainerRemovalError);
        Assert.Equal("sign-in expired", teardown.BlueprintCertificateRemovalError);
        Assert.Null(teardown.RevocationError);
        Assert.False(teardown.IsFullyCleanedUp);
    }

    [Fact]
    public async Task TeardownAsync_KeyAlreadyGone_ReportsItWithoutError()
    {
        AgentManager manager = BuildManager();
        AgentSession session = await manager.SpawnAsync(SpawnArgs(), CancellationToken.None);
        _blueprintGraphService
            .Setup(service =>
                service.RemoveBlueprintCertificateAsync(
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<Guid>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(false);

        AgentTeardownResult teardown = await manager.TeardownAsync(session);

        Assert.True(teardown.WasBlueprintKeyAlreadyRemoved);
        Assert.True(teardown.IsFullyCleanedUp);
    }

    [Theory]
    [InlineData("https://management.azure.com/", "https://management.azure.com/.default")]
    [InlineData("https://vault.azure.net", "https://vault.azure.net/.default")]
    public async Task HandleTokenRequest_Resource_RequestsDefaultScope(
        string resource,
        string expectedScope
    )
    {
        _agentTokenClient
            .Setup(client =>
                client.AcquireAgentTokenAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())
            )
            .ReturnsAsync(new AgentAccessToken("token", DateTimeOffset.UtcNow.AddHours(1)));
        AgentManager manager = BuildManager();

        await manager.HandleManagedIdentityTokenRequestAsync(
            IdentityContext(),
            new ManagedIdentityTokenRequest(
                IdentityHeader,
                AgentManager.SupportedManagedIdentityApiVersion,
                resource
            ),
            CancellationToken.None
        );

        _agentTokenClient.Verify(
            client => client.AcquireAgentTokenAsync(expectedScope, It.IsAny<CancellationToken>()),
            Times.Once()
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("wrong-identity-header")]
    [InlineData("expected-identity-heade")]
    public async Task HandleTokenRequest_WrongIdentityHeader_Returns401(string? identityHeader)
    {
        AgentManager manager = BuildManager();

        ManagedIdentityTokenResult tokenResult =
            await manager.HandleManagedIdentityTokenRequestAsync(
                IdentityContext(),
                new ManagedIdentityTokenRequest(
                    identityHeader,
                    AgentManager.SupportedManagedIdentityApiVersion,
                    "https://vault.azure.net"
                ),
                CancellationToken.None
            );

        Assert.Equal(401, tokenResult.StatusCode);
        VerifyNoAgentTokenRequested();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("2017-09-01")]
    public async Task HandleTokenRequest_UnsupportedApiVersion_Returns400(string? apiVersion)
    {
        AgentManager manager = BuildManager();

        ManagedIdentityTokenResult tokenResult =
            await manager.HandleManagedIdentityTokenRequestAsync(
                IdentityContext(),
                new ManagedIdentityTokenRequest(
                    IdentityHeader,
                    apiVersion,
                    "https://vault.azure.net"
                ),
                CancellationToken.None
            );

        Assert.Equal(400, tokenResult.StatusCode);
        VerifyNoAgentTokenRequested();
    }

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    [InlineData("https://vault.azure.net offline_access")]
    public async Task HandleTokenRequest_MissingOrInvalidResource_Returns400(string? resource)
    {
        AgentManager manager = BuildManager();

        ManagedIdentityTokenResult tokenResult =
            await manager.HandleManagedIdentityTokenRequestAsync(
                IdentityContext(),
                new ManagedIdentityTokenRequest(
                    IdentityHeader,
                    AgentManager.SupportedManagedIdentityApiVersion,
                    resource
                ),
                CancellationToken.None
            );

        Assert.Equal(400, tokenResult.StatusCode);
        VerifyNoAgentTokenRequested();
    }

    [Fact]
    public async Task HandleTokenRequest_ExchangeFails_Returns400AndShowsReasonOnHost()
    {
        _agentTokenClient
            .Setup(client =>
                client.AcquireAgentTokenAsync(It.IsAny<string>(), It.IsAny<CancellationToken>())
            )
            .ThrowsAsync(
                new AgentTokenExchangeException(
                    "Entra ID did not issue a token for the agent identity.",
                    false,
                    new InvalidOperationException("AADSTS65001: consent missing")
                )
            );
        AgentManager manager = BuildManager();

        ManagedIdentityTokenResult tokenResult =
            await manager.HandleManagedIdentityTokenRequestAsync(
                IdentityContext(),
                new ManagedIdentityTokenRequest(
                    IdentityHeader,
                    AgentManager.SupportedManagedIdentityApiVersion,
                    "https://vault.azure.net"
                ),
                CancellationToken.None
            );

        Assert.Equal(400, tokenResult.StatusCode);
        ManagedIdentityErrorBody errorBody = Assert.IsType<ManagedIdentityErrorBody>(
            tokenResult.Body
        );
        Assert.DoesNotContain("AADSTS65001", errorBody.ErrorDescription);
        _agentConsole.Verify(
            console =>
                console.WriteWarning(It.Is<string>(warning => warning.Contains("AADSTS65001"))),
            Times.Once()
        );
    }

    private AgentManager BuildManager()
    {
        return new AgentManager(
            _graphSignIn.Object,
            _certificateAuthority.Object,
            _blueprintGraphService.Object,
            _tokenExchangeService.Object,
            _endpointHost.Object,
            _dockerService.Object,
            _agentConsole.Object,
            new AgentRetrySettings(3, TimeSpan.Zero),
            NullLogger.Instance
        );
    }

    private static AgentSpawnArgModel SpawnArgs(string? containerName = null)
    {
        AgentSpawnArgModel spawnArgs = new AgentSpawnArgModel();
        spawnArgs.BlueprintAppId = BlueprintAppId;
        spawnArgs.AgentAppId = AgentAppId;
        spawnArgs.TenantId = TenantId;
        spawnArgs.ContainerName = containerName;
        return spawnArgs;
    }

    private AgentIdentityContext IdentityContext()
    {
        return new AgentIdentityContext(AgentAppId, IdentityHeader, _agentTokenClient.Object);
    }

    private static AgentTokenExchangeException PropagationPendingException()
    {
        return new AgentTokenExchangeException(
            "Entra ID did not accept the blueprint certificate.",
            true,
            new InvalidOperationException("AADSTS700027: certificate is not registered")
        );
    }

    private void VerifyBlueprintKeyRemoved(Times times)
    {
        _blueprintGraphService.Verify(
            service =>
                service.RemoveBlueprintCertificateAsync(
                    AgentManager.GraphEndpoint,
                    GraphAccessToken,
                    BlueprintObjectId,
                    It.IsAny<Guid>(),
                    It.IsAny<CancellationToken>()
                ),
            times
        );
    }

    // rollback disposes the certificate after revoking it, so its thumbprint is recorded at the
    // moment of the call rather than read back by Verify
    private void VerifyCertificateRevoked(Times times)
    {
        int revocationCount = _revokedThumbprints.Count(revokedThumbprint =>
            revokedThumbprint == _issuedCertificateThumbprint
        );
        Assert.True(times.Validate(revocationCount));
    }

    private void VerifyNoAgentTokenRequested()
    {
        _agentTokenClient.Verify(
            client =>
                client.AcquireAgentTokenAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never()
        );
    }
}
