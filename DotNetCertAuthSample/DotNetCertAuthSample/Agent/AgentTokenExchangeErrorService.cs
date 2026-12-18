namespace DotNetCertAuthSample.Agent;

public static class AgentTokenExchangeErrorService
{
    // "the certificate used to sign the client assertion is not registered on application",
    // which is also what Entra returns while a just-added key is still propagating
    public const string CertificateNotRegisteredErrorCode = "AADSTS700027";

    public static bool IsCredentialNotYetRecognized(string? entraErrorMessage)
    {
        if (string.IsNullOrEmpty(entraErrorMessage))
        {
            return false;
        }
        return entraErrorMessage.Contains(
            CertificateNotRegisteredErrorCode,
            StringComparison.Ordinal
        );
    }
}
