namespace DotNetCertAuthSample.Agent;

public sealed class AgentTokenExchangeException : Exception
{
    public AgentTokenExchangeException(
        string message,
        bool isCredentialNotYetRecognized,
        Exception inner
    )
        : base(message, inner)
    {
        IsCredentialNotYetRecognized = isCredentialNotYetRecognized;
    }

    // Entra rejects a key that was just added to the blueprint until the change propagates
    public bool IsCredentialNotYetRecognized { get; }
}
