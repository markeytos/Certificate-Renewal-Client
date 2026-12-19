using System.ComponentModel;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace DotNetCertAuthSample.Agent;

public interface IDockerService
{
    Task RunDetachedContainerAsync(
        DockerContainerRequest containerRequest,
        CancellationToken cancellationToken
    );

    Task<bool> IsContainerNameInUseAsync(string containerName, CancellationToken cancellationToken);

    // removes only containers carrying this exact label, so a name that collides with someone
    // else's container can never cost them that container; returns false when none matched
    Task<bool> RemoveLabeledContainersAsync(
        string labelKey,
        string labelValue,
        CancellationToken cancellationToken
    );
}

public sealed class DockerService : IDockerService
{
    private const string DockerExecutable = "docker";
    private const string NoSuchContainerMessage = "No such container";

    public async Task RunDetachedContainerAsync(
        DockerContainerRequest containerRequest,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(containerRequest);
        ArgumentException.ThrowIfNullOrWhiteSpace(containerRequest.ContainerName);
        ArgumentException.ThrowIfNullOrWhiteSpace(containerRequest.Image);

        ProcessStartInfo dockerRun = CreateDockerStartInfo();
        dockerRun.ArgumentList.Add("run");
        dockerRun.ArgumentList.Add("--detach");
        // -it keeps the image's default shell alive so the developer can `docker exec` into it
        dockerRun.ArgumentList.Add("--interactive");
        dockerRun.ArgumentList.Add("--tty");
        dockerRun.ArgumentList.Add("--rm");
        dockerRun.ArgumentList.Add("--name");
        dockerRun.ArgumentList.Add(containerRequest.ContainerName);
        foreach (KeyValuePair<string, string> label in containerRequest.Labels)
        {
            dockerRun.ArgumentList.Add("--label");
            dockerRun.ArgumentList.Add($"{label.Key}={label.Value}");
        }
        // names only on the command line, values through the docker process's environment, so the
        // identity header never shows up in the host's process list
        foreach (
            KeyValuePair<
                string,
                string
            > environmentVariable in containerRequest.EnvironmentVariables
        )
        {
            dockerRun.ArgumentList.Add("--env");
            dockerRun.ArgumentList.Add(environmentVariable.Key);
            dockerRun.Environment[environmentVariable.Key] = environmentVariable.Value;
        }
        dockerRun.ArgumentList.Add(containerRequest.Image);

        DockerCommandOutput runOutput = await RunDockerAsync(dockerRun, cancellationToken);
        if (runOutput.ExitCode != 0)
        {
            throw new AgentUserErrorException(
                $"Docker could not start container '{containerRequest.ContainerName}': "
                    + runOutput.StandardError.Trim()
            );
        }
    }

    public async Task<bool> IsContainerNameInUseAsync(
        string containerName,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(containerName);

        // an anchored name filter, because `docker inspect <name>` also matches ID prefixes
        ProcessStartInfo dockerList = CreateDockerStartInfo();
        dockerList.ArgumentList.Add("ps");
        dockerList.ArgumentList.Add("--all");
        dockerList.ArgumentList.Add("--quiet");
        dockerList.ArgumentList.Add("--filter");
        dockerList.ArgumentList.Add($"name=^/{Regex.Escape(containerName)}$");

        DockerCommandOutput listOutput = await RunDockerAsync(dockerList, cancellationToken);
        if (listOutput.ExitCode != 0)
        {
            throw new AgentUserErrorException(
                "Docker could not be reached. Make sure Docker Desktop is running: "
                    + listOutput.StandardError.Trim()
            );
        }
        return !string.IsNullOrWhiteSpace(listOutput.StandardOutput);
    }

    public async Task<bool> RemoveLabeledContainersAsync(
        string labelKey,
        string labelValue,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(labelKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(labelValue);

        ProcessStartInfo dockerList = CreateDockerStartInfo();
        dockerList.ArgumentList.Add("ps");
        dockerList.ArgumentList.Add("--all");
        dockerList.ArgumentList.Add("--quiet");
        dockerList.ArgumentList.Add("--filter");
        dockerList.ArgumentList.Add($"label={labelKey}={labelValue}");

        DockerCommandOutput listOutput = await RunDockerAsync(dockerList, cancellationToken);
        if (listOutput.ExitCode != 0)
        {
            throw new AgentUserErrorException(
                "Docker could not list the agent's container: " + listOutput.StandardError.Trim()
            );
        }
        string[] labeledContainerIds = listOutput.StandardOutput.Split(
            '\n',
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
        );
        if (labeledContainerIds.Length == 0)
        {
            return false;
        }

        ProcessStartInfo dockerRemove = CreateDockerStartInfo();
        dockerRemove.ArgumentList.Add("rm");
        dockerRemove.ArgumentList.Add("--force");
        foreach (string labeledContainerId in labeledContainerIds)
        {
            dockerRemove.ArgumentList.Add(labeledContainerId);
        }

        DockerCommandOutput removeOutput = await RunDockerAsync(dockerRemove, cancellationToken);
        if (
            removeOutput.ExitCode != 0
            && !removeOutput.StandardError.Contains(
                NoSuchContainerMessage,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            throw new AgentUserErrorException(
                "Docker could not remove the agent's container: "
                    + removeOutput.StandardError.Trim()
            );
        }
        return true;
    }

    private static ProcessStartInfo CreateDockerStartInfo()
    {
        ProcessStartInfo dockerStartInfo = new ProcessStartInfo(DockerExecutable);
        dockerStartInfo.RedirectStandardOutput = true;
        dockerStartInfo.RedirectStandardError = true;
        dockerStartInfo.UseShellExecute = false;
        dockerStartInfo.CreateNoWindow = true;
        return dockerStartInfo;
    }

    private static async Task<DockerCommandOutput> RunDockerAsync(
        ProcessStartInfo dockerStartInfo,
        CancellationToken cancellationToken
    )
    {
        Process dockerProcess;
        try
        {
            dockerProcess =
                Process.Start(dockerStartInfo)
                ?? throw new AgentUserErrorException("Docker could not be started.");
        }
        catch (Win32Exception ex)
        {
            throw new AgentUserErrorException(
                "The Docker CLI was not found. Install Docker Desktop and make sure 'docker' is on your PATH.",
                ex
            );
        }

        using (dockerProcess)
        {
            Task<string> standardOutputTask = dockerProcess.StandardOutput.ReadToEndAsync(
                cancellationToken
            );
            Task<string> standardErrorTask = dockerProcess.StandardError.ReadToEndAsync(
                cancellationToken
            );
            try
            {
                await dockerProcess.WaitForExitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                // docker doesn't reliably get the signal we got (on Windows it has no console),
                // so stop it here or it may finish creating a container nobody cleans up
                dockerProcess.Kill(entireProcessTree: true);
                await dockerProcess.WaitForExitAsync(CancellationToken.None);
                throw;
            }
            // docker can exit from the same Ctrl+C before we notice the stop request; report
            // that as the cancellation it is rather than as a docker failure
            cancellationToken.ThrowIfCancellationRequested();
            return new DockerCommandOutput(
                dockerProcess.ExitCode,
                await standardOutputTask,
                await standardErrorTask
            );
        }
    }

    private sealed record DockerCommandOutput(
        int ExitCode,
        string StandardOutput,
        string StandardError
    );
}
