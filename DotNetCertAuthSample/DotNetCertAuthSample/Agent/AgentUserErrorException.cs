namespace DotNetCertAuthSample.Agent;

// a failure the developer can act on; its message is shown as-is, without a stack trace
public sealed class AgentUserErrorException : Exception
{
    public AgentUserErrorException(string message)
        : base(message) { }

    public AgentUserErrorException(string message, Exception inner)
        : base(message, inner) { }
}
