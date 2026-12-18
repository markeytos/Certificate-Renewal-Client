using System.Security.Cryptography.X509Certificates;
using Azure.Core;
using EZCAClient.Managers;
using EZCAClient.Models;
using Microsoft.Extensions.Logging;

namespace DotNetCertAuthSample.Agent;

public interface IAgentCertificateAuthority
{
    // returns the issued certificate without a private key; the caller holds the key
    Task<X509Certificate2> IssueCertificateAsync(
        string? caId,
        string hostName,
        string csrPem,
        int validityDays
    );

    Task RevokeCertificateAsync(X509Certificate2 certificate);
}

public sealed class EZCAAgentCertificateAuthority(
    HttpClient httpClient,
    ILogger logger,
    string ezcaUrl,
    TokenCredential ezcaCredential
) : IAgentCertificateAuthority
{
    public async Task<X509Certificate2> IssueCertificateAsync(
        string? caId,
        string hostName,
        string csrPem,
        int validityDays
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostName);
        ArgumentException.ThrowIfNullOrWhiteSpace(csrPem);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(validityDays);

        IEZCAClient ezcaClient = CreateClient();
        AvailableCAModel issuingCA = await SelectIssuingCAAsync(ezcaClient, caId);
        X509Certificate2? issuedCertificate = await ezcaClient.RequestCertificateAsync(
            issuingCA,
            csrPem,
            hostName,
            validityDays
        );
        return issuedCertificate
            ?? throw new AgentUserErrorException(
                $"EZCA did not issue a certificate for {hostName}. Make sure the domain is "
                    + "registered on the CA and you can request certificates for it."
            );
    }

    public async Task RevokeCertificateAsync(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        await CreateClient().RevokeCertificateAsync(certificate);
    }

    private IEZCAClient CreateClient()
    {
        return new EZCAClientClass(httpClient, logger, ezcaUrl, ezcaCredential);
    }

    // with no --caid, a developer who can issue from exactly one CA doesn't have to look it up
    private static async Task<AvailableCAModel> SelectIssuingCAAsync(
        IEZCAClient ezcaClient,
        string? caId
    )
    {
        AvailableCAModel[]? availableCAs = await ezcaClient.GetAvailableCAsAsync();
        if (availableCAs is null || availableCAs.Length == 0)
        {
            throw new AgentUserErrorException(
                "You can't request certificates from any EZCA CA with this account."
            );
        }
        if (!string.IsNullOrWhiteSpace(caId))
        {
            return availableCAs.FirstOrDefault(availableCA =>
                    string.Equals(availableCA.CAID, caId, StringComparison.OrdinalIgnoreCase)
                )
                ?? throw new AgentUserErrorException(
                    $"No CA with ID {caId} is available to this account."
                );
        }
        if (availableCAs.Length == 1)
        {
            return availableCAs[0];
        }
        string caChoices = string.Join(
            Environment.NewLine,
            availableCAs.Select(availableCA =>
                $"  {availableCA.CAID}  {availableCA.CAFriendlyName}"
            )
        );
        throw new AgentUserErrorException(
            $"You can request from more than one CA. Pass --caid with one of:{Environment.NewLine}"
                + caChoices
        );
    }
}
