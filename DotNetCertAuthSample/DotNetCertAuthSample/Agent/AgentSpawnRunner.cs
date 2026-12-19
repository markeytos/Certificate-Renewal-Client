using System.Runtime.InteropServices;
using Azure.Identity;
using Microsoft.Extensions.Logging;

namespace DotNetCertAuthSample.Agent;

public static class AgentSpawnRunner
{
    // Ctrl+C, Ctrl+Break, closing the terminal and logoff/kill all clean up. Sign-in and EZCA
    // issuance can't always be interrupted, so a second Ctrl+C or Ctrl+Break is let through to
    // end the process; closing the terminal or logging off always waits for cleanup instead.
    private static readonly PosixSignal[] StopSignals =
    [
        PosixSignal.SIGINT,
        PosixSignal.SIGQUIT,
        PosixSignal.SIGTERM,
        PosixSignal.SIGHUP,
    ];

    // Windows ends the process as soon as a close/logoff/shutdown handler returns, so those
    // handlers hold on until cleanup is done; Windows itself still caps this at a few seconds
    private static readonly TimeSpan CleanupWaitLimit = TimeSpan.FromSeconds(30);

    private const string ExperimentalFeatureNotice =
        "agent-spawn is an experimental proof of concept for Entra Agent ID with EZCA. Do not "
        + "take a production dependency on it; contact Keytos to discuss agentic identity use cases.";

    public static async Task<int> RunAsync(AgentSpawnArgModel spawnArgs)
    {
        ArgumentNullException.ThrowIfNull(spawnArgs);
        IAgentConsole agentConsole = new AgentConsole();
        string? validationError = spawnArgs.Validate();
        if (validationError is not null)
        {
            agentConsole.WriteWarning(validationError);
            return 1;
        }
        agentConsole.WriteWarning(ExperimentalFeatureNotice);

        using ILoggerFactory loggerFactory = LoggerFactory.Create(logging =>
            logging.AddConsole().SetMinimumLevel(LogLevel.Critical)
        );
        ILogger logger = loggerFactory.CreateLogger("AgentSpawn");
        using HttpClient httpClient = new HttpClient();
        AgentManager manager = new AgentManager(
            new InteractiveAgentGraphSignInService(
                spawnArgs.TenantId,
                spawnArgs.SignInClientId,
                AgentManager.GraphEndpoint
            ),
            new EZCAAgentCertificateAuthority(
                httpClient,
                logger,
                spawnArgs.EZCAUrl,
                new DefaultAzureCredential(includeInteractiveCredentials: true)
            ),
            new AgentBlueprintGraphService(httpClient),
            new AgentTokenExchangeService(),
            new KestrelManagedIdentityEndpointHost(),
            new DockerService(),
            agentConsole,
            AgentRetrySettings.Default,
            logger
        );

        using ManualResetEventSlim cleanupFinished = new ManualResetEventSlim(false);
        using CancellationTokenSource stopRequested = new CancellationTokenSource();
        List<PosixSignalRegistration> stopSignalRegistrations = StopSignals
            .Select(stopSignal =>
                PosixSignalRegistration.Create(
                    stopSignal,
                    signalContext =>
                        RequestStop(signalContext, stopRequested, cleanupFinished, agentConsole)
                )
            )
            .ToList();
        try
        {
            AgentSession session;
            try
            {
                session = await manager.SpawnAsync(spawnArgs, stopRequested.Token);
            }
            catch (OperationCanceledException) when (stopRequested.IsCancellationRequested)
            {
                agentConsole.WriteWarning(
                    "Stopped before the agent was ready. Anything that could not be removed is "
                        + "listed above."
                );
                return 1;
            }
            catch (AgentUserErrorException ex)
            {
                agentConsole.WriteWarning(ex.Message);
                return 1;
            }

            AgentTeardownResult teardown;
            try
            {
                WriteSpawnedAgent(session, agentConsole);
                await WaitForStopAsync(stopRequested.Token);
            }
            finally
            {
                agentConsole.WriteInformation("Stopping the agent and cleaning up...");
                teardown = await manager.TeardownAsync(session);
            }

            WriteTeardownResult(teardown, agentConsole);
            return teardown.IsFullyCleanedUp ? 0 : 1;
        }
        finally
        {
            cleanupFinished.Set();
            foreach (PosixSignalRegistration stopSignalRegistration in stopSignalRegistrations)
            {
                stopSignalRegistration.Dispose();
            }
        }
    }

    private static void RequestStop(
        PosixSignalContext signalContext,
        CancellationTokenSource stopRequested,
        ManualResetEventSlim cleanupFinished,
        IAgentConsole agentConsole
    )
    {
        try
        {
            bool isRepeatedStop = stopRequested.IsCancellationRequested;
            bool isSessionEnding =
                signalContext.Signal is PosixSignal.SIGHUP or PosixSignal.SIGTERM;
            if (isRepeatedStop && !isSessionEnding)
            {
                return;
            }

            signalContext.Cancel = true;
            if (!isRepeatedStop)
            {
                stopRequested.Cancel();
                agentConsole.WriteWarning(
                    "Stopping and cleaning up. Press Ctrl+C again to quit immediately without "
                        + "cleaning up."
                );
            }
            if (isSessionEnding)
            {
                cleanupFinished.Wait(CleanupWaitLimit);
            }
        }
        catch (ObjectDisposedException)
        {
            // the command already finished; nothing left to stop
        }
    }

    private static async Task WaitForStopAsync(CancellationToken stopToken)
    {
        try
        {
            await Task.Delay(Timeout.Infinite, stopToken);
        }
        catch (OperationCanceledException) when (stopToken.IsCancellationRequested)
        {
            // the developer asked to stop; teardown follows
        }
    }

    private static void WriteSpawnedAgent(AgentSession session, IAgentConsole agentConsole)
    {
        agentConsole.WriteSuccess(
            $"Agent container '{session.ContainerName}' is running as agent '{session.AgentAppId}'."
        );
        agentConsole.WriteInformation($"  Image:              {session.Image}");
        agentConsole.WriteInformation($"  Blueprint:          {session.BlueprintAppId}");
        agentConsole.WriteInformation($"  Tenant:             {session.TenantId}");
        agentConsole.WriteInformation(
            $"  Certificate:        {session.BlueprintCertificate.Thumbprint} (expires "
                + $"{session.BlueprintCertificate.NotAfter.ToUniversalTime():u})"
        );
        agentConsole.WriteInformation($"  IDENTITY_ENDPOINT:  {session.IdentityEndpoint}");
        agentConsole.WriteInformation(
            $"Open a shell in it with: docker exec -it {session.ContainerName} bash"
        );
        agentConsole.WriteInformation(
            "Keep this running while you use the agent. Press Ctrl+C to stop the agent and "
                + "clean up."
        );
    }

    private static void WriteTeardownResult(
        AgentTeardownResult teardown,
        IAgentConsole agentConsole
    )
    {
        if (teardown.ContainerRemovalError is not null)
        {
            agentConsole.WriteWarning(
                AgentCleanupMessages.ContainerNotRemoved(
                    teardown.ContainerName,
                    teardown.ContainerRemovalError
                )
            );
        }
        if (teardown.BlueprintCertificateRemovalError is not null)
        {
            agentConsole.WriteWarning(
                AgentCleanupMessages.BlueprintKeyNotRemoved(
                    teardown.BlueprintKeyId,
                    teardown.BlueprintCertificateRemovalError
                )
            );
        }
        else if (teardown.WasBlueprintKeyAlreadyRemoved)
        {
            agentConsole.WriteWarning(
                $"Certificate key '{teardown.BlueprintKeyId}' was already gone from the agent "
                    + "identity blueprint. Someone else may have replaced the blueprint's "
                    + "certificates while the agent was running."
            );
        }
        if (teardown.RevocationError is not null)
        {
            agentConsole.WriteWarning(
                AgentCleanupMessages.CertificateNotRevoked(
                    teardown.CertificateThumbprint,
                    teardown.RevocationError
                )
            );
        }
        if (teardown.IsFullyCleanedUp && teardown.WasBlueprintKeyAlreadyRemoved)
        {
            agentConsole.WriteSuccess(
                $"Agent '{teardown.ContainerName}' stopped and its certificate was revoked."
            );
        }
        else if (teardown.IsFullyCleanedUp)
        {
            agentConsole.WriteSuccess(
                $"Agent '{teardown.ContainerName}' stopped; its certificate was removed from the "
                    + "blueprint and revoked."
            );
        }
    }
}
