using DotNetCertAuthSample.Agent;
using Xunit;

namespace DotNetCertAuthSample.Test;

public class AgentSpawnArgModelTests
{
    private const string BlueprintAppId = "33333333-3333-3333-3333-333333333333";
    private const string AgentAppId = "44444444-4444-4444-4444-444444444444";

    [Fact]
    public void Validate_OnlyBlueprintAndAgent_IsValidWithDemoDefaults()
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();

        Assert.Null(spawnArgs.Validate());
        Assert.Equal(AgentSpawnArgModel.DemoTenantId, spawnArgs.TenantId);
        Assert.Equal(AgentSpawnArgModel.DemoSignInClientId, spawnArgs.SignInClientId);
        Assert.Equal("Aaron.DevAgent", spawnArgs.Domain);
    }

    [Fact]
    public void Validate_AgentIdNotGuid_IsError()
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.AgentAppId = "my-agent";

        Assert.Contains("--AgentAppId must be a GUID", spawnArgs.Validate());
    }

    [Fact]
    public void Validate_AgentIdSameAsBlueprint_IsError()
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.AgentAppId = BlueprintAppId.ToUpperInvariant();

        Assert.Contains("not the blueprint's", spawnArgs.Validate());
    }

    [Theory]
    [InlineData("contoso")]
    [InlineData("https://contoso.com")]
    [InlineData("10.0.0.1")]
    public void Validate_DomainNotDnsName_IsError(string domain)
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.Domain = domain;

        Assert.Contains("--Domain must be a DNS domain name", spawnArgs.Validate());
    }

    [Theory]
    [InlineData("Build-Agent")]
    [InlineData("build_agent")]
    [InlineData("-build")]
    [InlineData("a")]
    [InlineData("build-agent\n")]
    public void Validate_ContainerNameNotDnsLabel_IsError(string containerName)
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.ContainerName = containerName;

        Assert.Contains("--Name must be 2-63 lowercase letters", spawnArgs.Validate());
    }

    [Theory]
    [InlineData("contoso/agent@sha256:abc123")]
    [InlineData("localhost:5000/agent")]
    [InlineData("MyRegistry.azurecr.io/app:1")]
    [InlineData("contoso/agent:Release-1")]
    public void Validate_ValidImage_IsValid(string image)
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.Image = image;

        Assert.Null(spawnArgs.Validate());
    }

    [Theory]
    [InlineData("--privileged")]
    [InlineData("ubuntu bash")]
    [InlineData("Ubuntu")]
    [InlineData("ubuntu\n")]
    public void Validate_InvalidImage_IsError(string image)
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.Image = image;

        Assert.Contains("--Image must be a container image reference", spawnArgs.Validate());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Validate_ValidityNotPositive_IsError(int validityDays)
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.ValidityDays = validityDays;

        Assert.Contains("--Validity must be a positive number", spawnArgs.Validate());
    }

    [Fact]
    public void Validate_CaIdNotGuid_IsError()
    {
        AgentSpawnArgModel spawnArgs = SpawnArgs();
        spawnArgs.CaId = "my-ca";

        Assert.Contains("--caid must be a GUID", spawnArgs.Validate());
    }

    private static AgentSpawnArgModel SpawnArgs()
    {
        AgentSpawnArgModel spawnArgs = new AgentSpawnArgModel();
        spawnArgs.BlueprintAppId = BlueprintAppId;
        spawnArgs.AgentAppId = AgentAppId;
        return spawnArgs;
    }
}
