using System.Text.RegularExpressions;

namespace DotNetCertAuthSample.Agent;

public static partial class AgentInputValidation
{
    public static string? ValidateGuid(string flag, string? value)
    {
        if (Guid.TryParse(value, out _))
        {
            return null;
        }
        return $"{flag} must be a GUID.";
    }

    // the container name is also the DNS label of its certificate, so DNS rules apply
    public static string? ValidateContainerName(string flag, string? containerName)
    {
        if (containerName is null || ContainerNamePattern().IsMatch(containerName))
        {
            return null;
        }
        return $"{flag} must be 2-63 lowercase letters, digits or hyphens, and start and end with "
            + "a letter or digit.";
    }

    // rejecting a leading '-' keeps the value from being read as a docker flag
    public static string? ValidateContainerImage(string flag, string? image)
    {
        if (image is null)
        {
            return null;
        }
        // docker rejects uppercase in the repository path, but allows it in the registry host
        // (a first component containing '.' or ':', or localhost) and in the tag
        string imageWithoutDigest = image.Split('@')[0];
        int tagSeparator = imageWithoutDigest.LastIndexOf(':');
        string imageRepository = imageWithoutDigest;
        if (tagSeparator > imageWithoutDigest.LastIndexOf('/'))
        {
            imageRepository = imageWithoutDigest[..tagSeparator];
        }
        int firstPathSeparator = imageRepository.IndexOf('/');
        if (firstPathSeparator > 0)
        {
            string firstComponent = imageRepository[..firstPathSeparator];
            bool isRegistryHost =
                firstComponent.Contains('.')
                || firstComponent.Contains(':')
                || firstComponent == "localhost";
            if (isRegistryHost)
            {
                imageRepository = imageRepository[(firstPathSeparator + 1)..];
            }
        }
        if (
            ContainerImagePattern().IsMatch(image)
            && imageRepository == imageRepository.ToLowerInvariant()
        )
        {
            return null;
        }
        return $"{flag} must be a container image reference, e.g. mcr.microsoft.com/azure-cli:latest.";
    }

    public static string? ValidateDnsDomain(string flag, string? domain)
    {
        if (
            !string.IsNullOrWhiteSpace(domain)
            && Uri.CheckHostName(domain) == UriHostNameType.Dns
            && domain.Contains('.')
        )
        {
            return null;
        }
        return $"{flag} must be a DNS domain name, e.g. contoso.com.";
    }

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\z")]
    private static partial Regex ContainerNamePattern();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._/:@-]*\z")]
    private static partial Regex ContainerImagePattern();
}
