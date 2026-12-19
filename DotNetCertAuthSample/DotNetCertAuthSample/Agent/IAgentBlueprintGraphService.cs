using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DotNetCertAuthSample.Agent;

public interface IAgentBlueprintGraphService
{
    Task<string> ResolveBlueprintObjectIdAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintAppId,
        CancellationToken cancellationToken
    );

    Task AddBlueprintCertificateAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintObjectId,
        Guid keyId,
        X509Certificate2 certificate,
        string displayName,
        CancellationToken cancellationToken
    );

    // returns false when the blueprint no longer has a credential with this key ID
    Task<bool> RemoveBlueprintCertificateAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintObjectId,
        Guid keyId,
        CancellationToken cancellationToken
    );
}

// keyCredentials can only be replaced as a whole collection (addKey needs proof signed by a key
// already on the blueprint, which a fresh spawn does not hold), so every change is a
// read-modify-write. The lock file only serializes keytos processes on this machine; a change made
// elsewhere between the read and the write is lost.
public sealed class AgentBlueprintGraphService(HttpClient graphClient) : IAgentBlueprintGraphService
{
    private const string LockFileName = "agent-blueprint-credentials.lock";
    private const int MaxRawErrorLength = 300;
    private static readonly TimeSpan LockRetryDelay = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(60);

    public async Task<string> ResolveBlueprintObjectIdAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintAppId,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(graphEndpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(graphAccessToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(blueprintAppId);

        string blueprintLookupUrl =
            $"{graphEndpoint.TrimEnd('/')}/beta/applications/microsoft.graph.agentIdentityBlueprint"
            + $"?$filter=appId eq '{Uri.EscapeDataString(blueprintAppId)}'&$select=id";
        using HttpRequestMessage lookupRequest = new HttpRequestMessage(
            HttpMethod.Get,
            blueprintLookupUrl
        );
        lookupRequest.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            graphAccessToken
        );

        using HttpResponseMessage lookupResponse = await graphClient.SendAsync(
            lookupRequest,
            cancellationToken
        );
        string lookupContent = await lookupResponse.Content.ReadAsStringAsync(cancellationToken);
        if (!lookupResponse.IsSuccessStatusCode)
        {
            throw new AgentUserErrorException(
                $"Microsoft Graph could not read agent identity blueprint '{blueprintAppId}' "
                    + $"({(int)lookupResponse.StatusCode}): {ReadGraphErrorMessage(lookupContent)}"
            );
        }

        JsonArray? matchingBlueprints = JsonNode.Parse(lookupContent)?["value"]?.AsArray();
        if (matchingBlueprints is null || matchingBlueprints.Count == 0)
        {
            throw new AgentUserErrorException(
                $"No agent identity blueprint with app ID '{blueprintAppId}' was found, or the "
                    + "signed-in account cannot read it."
            );
        }

        // the id is put into Graph URLs and logs, so only a real object ID is accepted
        string? blueprintObjectId = matchingBlueprints[0]?["id"]?.GetValue<string>();
        if (!Guid.TryParse(blueprintObjectId, out _))
        {
            throw new InvalidOperationException(
                "Microsoft Graph returned a blueprint without a valid object ID."
            );
        }
        return blueprintObjectId!;
    }

    public async Task AddBlueprintCertificateAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintObjectId,
        Guid keyId,
        X509Certificate2 certificate,
        string displayName,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(graphEndpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(graphAccessToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(blueprintObjectId);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);

        await using FileStream credentialLock = await AcquireCredentialLockAsync(cancellationToken);
        JsonArray keyCredentials = await ReadBlueprintKeyCredentialsAsync(
            graphEndpoint,
            graphAccessToken,
            blueprintObjectId,
            cancellationToken
        );

        JsonObject newKeyCredential = new JsonObject();
        newKeyCredential["keyId"] = keyId.ToString();
        newKeyCredential["type"] = "AsymmetricX509Cert";
        newKeyCredential["usage"] = "Verify";
        newKeyCredential["key"] = Convert.ToBase64String(certificate.RawData);
        newKeyCredential["displayName"] = displayName;
        keyCredentials.Add(newKeyCredential);

        await UpdateBlueprintKeyCredentialsAsync(
            graphEndpoint,
            graphAccessToken,
            blueprintObjectId,
            keyCredentials,
            cancellationToken
        );
    }

    public async Task<bool> RemoveBlueprintCertificateAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintObjectId,
        Guid keyId,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(graphEndpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(graphAccessToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(blueprintObjectId);

        await using FileStream credentialLock = await AcquireCredentialLockAsync(cancellationToken);
        JsonArray keyCredentials = await ReadBlueprintKeyCredentialsAsync(
            graphEndpoint,
            graphAccessToken,
            blueprintObjectId,
            cancellationToken
        );

        JsonArray remainingKeyCredentials = new JsonArray();
        bool hadKeyCredential = false;
        foreach (JsonNode? keyCredential in keyCredentials)
        {
            if (keyCredential is null)
            {
                continue;
            }
            string? existingKeyId = keyCredential["keyId"]?.GetValue<string>();
            if (Guid.TryParse(existingKeyId, out Guid existingKeyGuid) && existingKeyGuid == keyId)
            {
                hadKeyCredential = true;
                continue;
            }
            remainingKeyCredentials.Add(keyCredential.DeepClone());
        }

        if (!hadKeyCredential)
        {
            return false;
        }

        await UpdateBlueprintKeyCredentialsAsync(
            graphEndpoint,
            graphAccessToken,
            blueprintObjectId,
            remainingKeyCredentials,
            cancellationToken
        );
        return true;
    }

    // Graph only returns each credential's key on a single-object read (a list query always
    // returns key: null), and the PATCH must send every existing key back intact
    private async Task<JsonArray> ReadBlueprintKeyCredentialsAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintObjectId,
        CancellationToken cancellationToken
    )
    {
        string blueprintReadUrl =
            $"{graphEndpoint.TrimEnd('/')}/beta/applications/"
            + $"{Uri.EscapeDataString(blueprintObjectId)}/microsoft.graph.agentIdentityBlueprint"
            + "?$select=keyCredentials";
        using HttpRequestMessage readRequest = new HttpRequestMessage(
            HttpMethod.Get,
            blueprintReadUrl
        );
        readRequest.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            graphAccessToken
        );

        using HttpResponseMessage readResponse = await graphClient.SendAsync(
            readRequest,
            cancellationToken
        );
        string readContent = await readResponse.Content.ReadAsStringAsync(cancellationToken);
        if (!readResponse.IsSuccessStatusCode)
        {
            throw new AgentUserErrorException(
                "Microsoft Graph could not read the certificates of the agent identity blueprint "
                    + $"({(int)readResponse.StatusCode}): {ReadGraphErrorMessage(readContent)}"
            );
        }

        // the PATCH replaces the whole collection, so a read that can't be trusted to hold every
        // existing key must stop here rather than drop the keys it is missing
        if (JsonNode.Parse(readContent)?["keyCredentials"] is not JsonArray keyCredentials)
        {
            throw new AgentUserErrorException(
                "Microsoft Graph did not return the certificates of the agent identity blueprint, "
                    + "so its credentials were left unchanged."
            );
        }
        if (keyCredentials.Any(keyCredential => keyCredential?["key"] is not JsonValue))
        {
            throw new AgentUserErrorException(
                "Microsoft Graph returned a certificate of the agent identity blueprint without "
                    + "its key, so its credentials were left unchanged."
            );
        }
        return keyCredentials.DeepClone().AsArray();
    }

    private async Task UpdateBlueprintKeyCredentialsAsync(
        string graphEndpoint,
        string graphAccessToken,
        string blueprintObjectId,
        JsonArray keyCredentials,
        CancellationToken cancellationToken
    )
    {
        string blueprintUpdateUrl =
            $"{graphEndpoint.TrimEnd('/')}/beta/applications/"
            + $"{Uri.EscapeDataString(blueprintObjectId)}/microsoft.graph.agentIdentityBlueprint";
        JsonObject updateBody = new JsonObject();
        updateBody["keyCredentials"] = keyCredentials;
        using HttpRequestMessage updateRequest = new HttpRequestMessage(
            HttpMethod.Patch,
            blueprintUpdateUrl
        );
        updateRequest.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            graphAccessToken
        );
        updateRequest.Content = new StringContent(
            updateBody.ToJsonString(),
            Encoding.UTF8,
            "application/json"
        );

        using HttpResponseMessage updateResponse = await graphClient.SendAsync(
            updateRequest,
            cancellationToken
        );
        if (!updateResponse.IsSuccessStatusCode)
        {
            string updateContent = await updateResponse.Content.ReadAsStringAsync(
                cancellationToken
            );
            throw new AgentUserErrorException(
                "Microsoft Graph rejected the agent identity blueprint credential update "
                    + $"({(int)updateResponse.StatusCode}): {ReadGraphErrorMessage(updateContent)}"
            );
        }
    }

    private static string ReadGraphErrorMessage(string graphResponseContent)
    {
        try
        {
            if (
                JsonNode.Parse(graphResponseContent) is JsonObject graphResponse
                && graphResponse["error"] is JsonObject graphError
                && graphError["message"] is JsonValue graphErrorMessage
                && graphErrorMessage.TryGetValue(out string? errorMessage)
                && !string.IsNullOrWhiteSpace(errorMessage)
            )
            {
                return errorMessage;
            }
        }
        catch (JsonException)
        {
            // not JSON (e.g. a gateway's HTML error page); described by the fallback below
        }

        if (string.IsNullOrWhiteSpace(graphResponseContent))
        {
            return "no error details returned";
        }
        if (graphResponseContent.Length <= MaxRawErrorLength)
        {
            return graphResponseContent;
        }
        return graphResponseContent[..MaxRawErrorLength] + "...";
    }

    private static async Task<FileStream> AcquireCredentialLockAsync(
        CancellationToken cancellationToken
    )
    {
        string lockDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "keytos"
        );
        Directory.CreateDirectory(lockDirectory);
        string lockPath = Path.Combine(lockDirectory, LockFileName);

        DateTimeOffset lockDeadline = DateTimeOffset.UtcNow + LockTimeout;
        while (true)
        {
            try
            {
                return new FileStream(
                    lockPath,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None
                );
            }
            catch (IOException) when (DateTimeOffset.UtcNow < lockDeadline)
            {
                await Task.Delay(LockRetryDelay, cancellationToken);
            }
        }
    }
}
