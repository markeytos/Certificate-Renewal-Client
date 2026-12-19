namespace DotNetCertAuthSample.Agent;

public interface IAgentConsole
{
    void WriteInformation(string message);

    void WriteWarning(string message);

    void WriteSuccess(string message);
}

public sealed class AgentConsole : IAgentConsole
{
    public void WriteInformation(string message)
    {
        Write(message, null);
    }

    public void WriteWarning(string message)
    {
        Write(message, ConsoleColor.Yellow);
    }

    public void WriteSuccess(string message)
    {
        Write(message, ConsoleColor.Green);
    }

    // after a terminal hangup, writing to it throws; agent cleanup still has to run to completion
    private static void Write(string message, ConsoleColor? color)
    {
        try
        {
            if (color is not null)
            {
                Console.ForegroundColor = color.Value;
            }
            Console.WriteLine(message);
        }
        catch (IOException)
        {
            // the terminal is gone, so nobody is left to read the message
        }
        finally
        {
            try
            {
                Console.ResetColor();
            }
            catch (IOException)
            {
                // same as above
            }
        }
    }
}
