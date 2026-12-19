using System.Security.Cryptography.X509Certificates;
using Microsoft.Identity.Client;

namespace DotNetCertAuthSample.Agent;

public interface IAgentTokenExchangeService
{
    IAgentTokenClient CreateAgentTokenClient(
        string tenantAuthority,
        string tokenExchangeScope,
        string blueprintAppId,
        string agentAppId,
        X509Certificate2 blueprintCertificate
    );
}

public interface IAgentTokenClient
{
    Task VerifyBlueprintCredentialAsync(CancellationToken cancellationToken);

    Task<AgentAccessToken> AcquireAgentTokenAsync(
        string scope,
        CancellationToken cancellationToken
    );
}

public sealed class AgentTokenExchangeService : IAgentTokenExchangeService
{
    public IAgentTokenClient CreateAgentTokenClient(
        string tenantAuthority,
        string tokenExchangeScope,
        string blueprintAppId,
        string agentAppId,
        X509Certificate2 blueprintCertificate
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantAuthority);
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenExchangeScope);
        ArgumentException.ThrowIfNullOrWhiteSpace(blueprintAppId);
        ArgumentException.ThrowIfNullOrWhiteSpace(agentAppId);
        ArgumentNullException.ThrowIfNull(blueprintCertificate);
        if (!blueprintCertificate.HasPrivateKey)
        {
            throw new ArgumentException(
                "The blueprint certificate must include its private key.",
                nameof(blueprintCertificate)
            );
        }

        return new MsalAgentTokenClient(
            tenantAuthority,
            tokenExchangeScope,
            blueprintAppId,
            agentAppId,
            blueprintCertificate
        );
    }
}

// Entra Agent ID app-only flow: the blueprint signs in with its certificate and asks for an
// exchange token scoped to one agent (fmi_path), and the agent presents that token as its
// client assertion to get the resource token
public sealed class MsalAgentTokenClient : IAgentTokenClient
{
    private readonly IConfidentialClientApplication _blueprintApplication;
    private readonly IConfidentialClientApplication _agentApplication;
    private readonly string _agentAppId;
    private readonly string _tokenExchangeScope;

    public MsalAgentTokenClient(
        string tenantAuthority,
        string tokenExchangeScope,
        string blueprintAppId,
        string agentAppId,
        X509Certificate2 blueprintCertificate
    )
    {
        _agentAppId = agentAppId;
        _tokenExchangeScope = tokenExchangeScope;
        _blueprintApplication = ConfidentialClientApplicationBuilder
            .Create(blueprintAppId)
            .WithAuthority(tenantAuthority)
            .WithCertificate(blueprintCertificate)
            .Build();
        _agentApplication = ConfidentialClientApplicationBuilder
            .Create(agentAppId)
            .WithAuthority(tenantAuthority)
            .WithClientAssertion(
                (AssertionRequestOptions assertionOptions) =>
                    GetBlueprintExchangeTokenAsync(assertionOptions.CancellationToken)
            )
            .Build();
    }

    public async Task VerifyBlueprintCredentialAsync(CancellationToken cancellationToken)
    {
        await GetBlueprintExchangeTokenAsync(cancellationToken);
    }

    public async Task<AgentAccessToken> AcquireAgentTokenAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scope);
        try
        {
            AuthenticationResult agentToken = await _agentApplication
                .AcquireTokenForClient([scope])
                .ExecuteAsync(cancellationToken);
            return new AgentAccessToken(agentToken.AccessToken, agentToken.ExpiresOn);
        }
        catch (MsalException ex)
        {
            throw new AgentTokenExchangeException(
                "Entra ID did not issue a token for the agent identity.",
                AgentTokenExchangeErrorService.IsCredentialNotYetRecognized(ex.Message),
                ex
            );
        }
    }

    private async Task<string> GetBlueprintExchangeTokenAsync(CancellationToken cancellationToken)
    {
        try
        {
            AuthenticationResult exchangeToken = await _blueprintApplication
                .AcquireTokenForClient([_tokenExchangeScope])
                .WithFmiPath(_agentAppId)
                .ExecuteAsync(cancellationToken);
            return exchangeToken.AccessToken;
        }
        catch (MsalException ex)
        {
            throw new AgentTokenExchangeException(
                "Entra ID did not accept the blueprint certificate.",
                AgentTokenExchangeErrorService.IsCredentialNotYetRecognized(ex.Message),
                ex
            );
        }
    }
}
