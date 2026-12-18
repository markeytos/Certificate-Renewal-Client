using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using DotNetCertAuthSample.Agent;
using Xunit;

namespace DotNetCertAuthSample.Test;

public class AgentBlueprintGraphServiceTests : IDisposable
{
    private const string GraphEndpoint = "https://graph.microsoft.com";
    private const string GraphAccessToken = "graph-token";
    private const string BlueprintAppId = "33333333-3333-3333-3333-333333333333";
    private const string BlueprintObjectId = "66666666-6666-6666-6666-666666666666";
    private const string ExistingKeyId = "77777777-7777-7777-7777-777777777777";
    private const string ExistingKeyValue = "TUlJQmV4aXN0aW5n";

    private readonly RecordingGraphHandler _graphHandler = new RecordingGraphHandler();
    private readonly RSA _certificateKey = RSA.Create(2048);
    private readonly X509Certificate2 _certificate;

    public AgentBlueprintGraphServiceTests()
    {
        CertificateRequest certificateRequest = new CertificateRequest(
            "CN=agent.agents.contoso.com",
            _certificateKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        _certificate = certificateRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(1)
        );
    }

    public void Dispose()
    {
        _certificate.Dispose();
        _certificateKey.Dispose();
        _graphHandler.Dispose();
    }

    [Fact]
    public async Task ResolveBlueprintObjectIdAsync_BlueprintExists_FiltersByAppIdAndReturnsObjectId()
    {
        _graphHandler.EnqueueResponse(
            HttpStatusCode.OK,
            $"{{\"value\":[{{\"id\":\"{BlueprintObjectId}\"}}]}}"
        );

        string blueprintObjectId = await BuildService()
            .ResolveBlueprintObjectIdAsync(
                GraphEndpoint,
                GraphAccessToken,
                BlueprintAppId,
                CancellationToken.None
            );

        Assert.Equal(BlueprintObjectId, blueprintObjectId);
        RecordedGraphRequest blueprintLookup = Assert.Single(_graphHandler.Requests);
        Assert.Equal(HttpMethod.Get, blueprintLookup.Method);
        Assert.Contains(
            "/beta/applications/microsoft.graph.agentIdentityBlueprint",
            blueprintLookup.Url
        );
        Assert.Contains(
            $"appId eq '{BlueprintAppId}'",
            Uri.UnescapeDataString(blueprintLookup.Url)
        );
        Assert.Equal($"Bearer {GraphAccessToken}", blueprintLookup.Authorization);
    }

    [Fact]
    public async Task ResolveBlueprintObjectIdAsync_IdNotGuid_Throws()
    {
        _graphHandler.EnqueueResponse(
            HttpStatusCode.OK,
            "{\"value\":[{\"id\":\"not-a-guid\\r\\ninjected\"}]}"
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            BuildService()
                .ResolveBlueprintObjectIdAsync(
                    GraphEndpoint,
                    GraphAccessToken,
                    BlueprintAppId,
                    CancellationToken.None
                )
        );
    }

    [Fact]
    public async Task ResolveBlueprintObjectIdAsync_BlueprintNotFound_ThrowsResourceNotFound()
    {
        _graphHandler.EnqueueResponse(HttpStatusCode.OK, "{\"value\":[]}");

        await Assert.ThrowsAsync<AgentUserErrorException>(() =>
            BuildService()
                .ResolveBlueprintObjectIdAsync(
                    GraphEndpoint,
                    GraphAccessToken,
                    BlueprintAppId,
                    CancellationToken.None
                )
        );
    }

    [Fact]
    public async Task ResolveBlueprintObjectIdAsync_LookupForbidden_ThrowsWithGraphErrorMessage()
    {
        _graphHandler.EnqueueResponse(
            HttpStatusCode.Forbidden,
            "{\"error\":{\"code\":\"Authorization_RequestDenied\",\"message\":\"Insufficient privileges to complete the operation.\"}}"
        );

        AgentUserErrorException lookupFailure = await Assert.ThrowsAsync<AgentUserErrorException>(
            () =>
                BuildService()
                    .ResolveBlueprintObjectIdAsync(
                        GraphEndpoint,
                        GraphAccessToken,
                        BlueprintAppId,
                        CancellationToken.None
                    )
        );

        Assert.Contains("403", lookupFailure.Message);
        Assert.Contains("Insufficient privileges", lookupFailure.Message);
    }

    [Fact]
    public async Task AddBlueprintCertificateAsync_ExistingCredentials_PatchesThemBackWithNewKey()
    {
        GivenBlueprintWithExistingKey();
        _graphHandler.EnqueueResponse(HttpStatusCode.NoContent, string.Empty);
        Guid newKeyId = Guid.NewGuid();

        await BuildService()
            .AddBlueprintCertificateAsync(
                GraphEndpoint,
                GraphAccessToken,
                BlueprintObjectId,
                newKeyId,
                _certificate,
                "keytos-agent build-agent",
                CancellationToken.None
            );

        Assert.Equal(2, _graphHandler.Requests.Count);
        RecordedGraphRequest credentialRead = _graphHandler.Requests[0];
        Assert.Equal(HttpMethod.Get, credentialRead.Method);
        Assert.Equal(
            $"{GraphEndpoint}/beta/applications/{BlueprintObjectId}/microsoft.graph.agentIdentityBlueprint?$select=keyCredentials",
            credentialRead.Url
        );

        RecordedGraphRequest blueprintUpdate = _graphHandler.Requests[1];
        Assert.Equal(HttpMethod.Patch, blueprintUpdate.Method);
        Assert.Equal(
            $"{GraphEndpoint}/beta/applications/{BlueprintObjectId}/microsoft.graph.agentIdentityBlueprint",
            blueprintUpdate.Url
        );
        JsonArray patchedKeyCredentials = JsonNode.Parse(blueprintUpdate.Body)![
            "keyCredentials"
        ]!.AsArray();
        Assert.Equal(2, patchedKeyCredentials.Count);
        Assert.Equal(ExistingKeyId, patchedKeyCredentials[0]!["keyId"]!.GetValue<string>());
        Assert.Equal("existing", patchedKeyCredentials[0]!["displayName"]!.GetValue<string>());
        Assert.Equal(ExistingKeyValue, patchedKeyCredentials[0]!["key"]!.GetValue<string>());
        JsonNode newKeyCredential = patchedKeyCredentials[1]!;
        Assert.Equal(newKeyId.ToString(), newKeyCredential["keyId"]!.GetValue<string>());
        Assert.Equal("AsymmetricX509Cert", newKeyCredential["type"]!.GetValue<string>());
        Assert.Equal("Verify", newKeyCredential["usage"]!.GetValue<string>());
        Assert.Equal(
            Convert.ToBase64String(_certificate.RawData),
            newKeyCredential["key"]!.GetValue<string>()
        );
        Assert.Equal(
            "keytos-agent build-agent",
            newKeyCredential["displayName"]!.GetValue<string>()
        );
    }

    [Fact]
    public async Task AddBlueprintCertificateAsync_CredentialReadFails_ThrowsWithoutPatching()
    {
        _graphHandler.EnqueueResponse(
            HttpStatusCode.Forbidden,
            "{\"error\":{\"message\":\"Insufficient privileges to complete the operation.\"}}"
        );

        AgentUserErrorException readFailure = await Assert.ThrowsAsync<AgentUserErrorException>(
            () =>
                BuildService()
                    .AddBlueprintCertificateAsync(
                        GraphEndpoint,
                        GraphAccessToken,
                        BlueprintObjectId,
                        Guid.NewGuid(),
                        _certificate,
                        "keytos-agent build-agent",
                        CancellationToken.None
                    )
        );

        Assert.Contains("403", readFailure.Message);
        Assert.Single(_graphHandler.Requests);
    }

    [Fact]
    public async Task AddBlueprintCertificateAsync_PatchFailsWithStringError_UsesRawBody()
    {
        GivenBlueprintWithExistingKey();
        _graphHandler.EnqueueResponse(HttpStatusCode.BadRequest, "{\"error\":\"plain text\"}");

        AgentUserErrorException updateFailure = await Assert.ThrowsAsync<AgentUserErrorException>(
            () =>
                BuildService()
                    .AddBlueprintCertificateAsync(
                        GraphEndpoint,
                        GraphAccessToken,
                        BlueprintObjectId,
                        Guid.NewGuid(),
                        _certificate,
                        "keytos-agent build-agent",
                        CancellationToken.None
                    )
        );

        Assert.Contains("400", updateFailure.Message);
        Assert.Contains("plain text", updateFailure.Message);
    }

    [Fact]
    public async Task AddBlueprintCertificateAsync_PatchFailsWithLongHtml_TruncatesBody()
    {
        GivenBlueprintWithExistingKey();
        string gatewayErrorPage = "<html>" + new string('x', 1000) + "</html>";
        _graphHandler.EnqueueResponse(HttpStatusCode.BadGateway, gatewayErrorPage);

        AgentUserErrorException updateFailure = await Assert.ThrowsAsync<AgentUserErrorException>(
            () =>
                BuildService()
                    .AddBlueprintCertificateAsync(
                        GraphEndpoint,
                        GraphAccessToken,
                        BlueprintObjectId,
                        Guid.NewGuid(),
                        _certificate,
                        "keytos-agent build-agent",
                        CancellationToken.None
                    )
        );

        Assert.Contains("502", updateFailure.Message);
        Assert.DoesNotContain("</html>", updateFailure.Message);
        Assert.EndsWith("...", updateFailure.Message);
    }

    [Fact]
    public async Task RemoveBlueprintCertificateAsync_KeyPresent_PatchesRemainingCredentials()
    {
        Guid agentKeyId = Guid.NewGuid();
        _graphHandler.EnqueueResponse(
            HttpStatusCode.OK,
            KeyCredentialsBody(
                $"{{\"keyId\":\"{ExistingKeyId}\",\"displayName\":\"existing\",\"key\":\"{ExistingKeyValue}\"}},"
                    + $"{{\"keyId\":\"{agentKeyId}\",\"displayName\":\"keytos-agent\",\"key\":\"QUdFTlQ=\"}}"
            )
        );
        _graphHandler.EnqueueResponse(HttpStatusCode.NoContent, string.Empty);

        bool wasOnBlueprint = await BuildService()
            .RemoveBlueprintCertificateAsync(
                GraphEndpoint,
                GraphAccessToken,
                BlueprintObjectId,
                agentKeyId,
                CancellationToken.None
            );

        Assert.True(wasOnBlueprint);
        JsonArray remainingKeyCredentials = JsonNode.Parse(_graphHandler.Requests[1].Body)![
            "keyCredentials"
        ]!.AsArray();
        JsonNode remainingKeyCredential = Assert.Single(remainingKeyCredentials)!;
        Assert.Equal(ExistingKeyId, remainingKeyCredential["keyId"]!.GetValue<string>());
        Assert.Equal(ExistingKeyValue, remainingKeyCredential["key"]!.GetValue<string>());
    }

    [Fact]
    public async Task RemoveBlueprintCertificateAsync_KeyAbsent_ReturnsFalseWithoutPatching()
    {
        GivenBlueprintWithExistingKey();

        bool wasOnBlueprint = await BuildService()
            .RemoveBlueprintCertificateAsync(
                GraphEndpoint,
                GraphAccessToken,
                BlueprintObjectId,
                Guid.NewGuid(),
                CancellationToken.None
            );

        Assert.False(wasOnBlueprint);
        RecordedGraphRequest credentialRead = Assert.Single(_graphHandler.Requests);
        Assert.Equal(HttpMethod.Get, credentialRead.Method);
    }

    private AgentBlueprintGraphService BuildService()
    {
        return new AgentBlueprintGraphService(new HttpClient(_graphHandler, disposeHandler: false));
    }

    private void GivenBlueprintWithExistingKey()
    {
        _graphHandler.EnqueueResponse(
            HttpStatusCode.OK,
            KeyCredentialsBody(
                $"{{\"keyId\":\"{ExistingKeyId}\",\"displayName\":\"existing\",\"type\":\"AsymmetricX509Cert\",\"usage\":\"Verify\",\"key\":\"{ExistingKeyValue}\"}}"
            )
        );
    }

    private static string KeyCredentialsBody(string keyCredentialsJson)
    {
        return $"{{\"keyCredentials\":[{keyCredentialsJson}]}}";
    }

    private sealed record RecordedGraphRequest(
        HttpMethod Method,
        string Url,
        string? Authorization,
        string Body
    );

    private sealed class RecordingGraphHandler : HttpMessageHandler
    {
        private readonly Queue<(HttpStatusCode StatusCode, string Body)> _responses = new();

        public List<RecordedGraphRequest> Requests { get; } = [];

        public void EnqueueResponse(HttpStatusCode statusCode, string body)
        {
            _responses.Enqueue((statusCode, body));
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            string requestBody = request.Content is null
                ? string.Empty
                : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add(
                new RecordedGraphRequest(
                    request.Method,
                    request.RequestUri!.ToString(),
                    request.Headers.Authorization?.ToString(),
                    requestBody
                )
            );
            (HttpStatusCode statusCode, string responseBody) = _responses.Dequeue();
            HttpResponseMessage response = new HttpResponseMessage(statusCode);
            response.Content = new StringContent(responseBody, Encoding.UTF8, "application/json");
            return response;
        }
    }
}
