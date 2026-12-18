using Azure.Core;
using Azure.Identity;

namespace DotNetCertAuthSample.Agent;

public interface IAgentGraphSignInService
{
    // signs the developer in interactively and returns the account they signed in as
    Task<string> SignInAsync(CancellationToken cancellationToken);

    // never prompts: cleanup can't wait on a browser
    Task<string> GetAccessTokenAsync(CancellationToken cancellationToken);
}

// Signs in to the developer's own app registration, which holds high-privilege Graph consent.
// Azure.Identity keeps its tokens in this process's memory only, so nothing that can rewrite the
// blueprint's credentials is left on disk, and every spawn signs in once.
public sealed class InteractiveAgentGraphSignInService : IAgentGraphSignInService
{
    // the loopback redirect the app registration lists under "Mobile and desktop applications"
    public static readonly Uri RedirectUri = new Uri("http://localhost:6969");

    private readonly InteractiveBrowserCredential _signInCredential;
    private readonly TokenRequestContext _blueprintTokenRequest;

    public InteractiveAgentGraphSignInService(
        string tenantId,
        string signInClientId,
        string graphEndpoint
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantId);
        ArgumentException.ThrowIfNullOrWhiteSpace(signInClientId);
        ArgumentException.ThrowIfNullOrWhiteSpace(graphEndpoint);

        InteractiveBrowserCredentialOptions signInOptions =
            new InteractiveBrowserCredentialOptions();
        signInOptions.TenantId = tenantId;
        signInOptions.ClientId = signInClientId;
        signInOptions.RedirectUri = RedirectUri;
        // a token request that needs a sign-in fails instead of opening a browser
        signInOptions.DisableAutomaticAuthentication = true;
        _signInCredential = new InteractiveBrowserCredential(signInOptions);

        string graphScopePrefix = graphEndpoint.TrimEnd('/');
        _blueprintTokenRequest = new TokenRequestContext([
            $"{graphScopePrefix}/AgentIdentityBlueprint.Read.All",
            $"{graphScopePrefix}/AgentIdentityBlueprint.AddRemoveCreds.All",
        ]);
    }

    public async Task<string> SignInAsync(CancellationToken cancellationToken)
    {
        try
        {
            AuthenticationRecord signedInAccount = await _signInCredential.AuthenticateAsync(
                _blueprintTokenRequest,
                cancellationToken
            );
            return signedInAccount.Username;
        }
        catch (AuthenticationFailedException ex)
        {
            throw new AgentUserErrorException(
                "Signing in to Microsoft Graph failed: " + ex.Message,
                ex
            );
        }
    }

    public async Task<string> GetAccessTokenAsync(CancellationToken cancellationToken)
    {
        try
        {
            AccessToken graphToken = await _signInCredential.GetTokenAsync(
                _blueprintTokenRequest,
                cancellationToken
            );
            return graphToken.Token;
        }
        catch (AuthenticationRequiredException ex)
        {
            throw new AgentUserErrorException(
                "The Microsoft Graph sign-in from the start of this run can no longer be "
                    + "refreshed without signing in again.",
                ex
            );
        }
        catch (AuthenticationFailedException ex)
        {
            throw new AgentUserErrorException(
                "Getting a Microsoft Graph token failed: " + ex.Message,
                ex
            );
        }
    }
}
