using CommandLine;

namespace DotNetCertAuthSample.Agent;

[Verb(
    "agent-spawn",
    HelpText = "EXPERIMENTAL proof of concept, not for production use: runs a Docker container as "
        + "an Entra agent identity, through an EZCA certificate on the agent's blueprint, until "
        + "you press Ctrl+C. Contact Keytos to discuss agentic identity use cases."
)]
public class AgentSpawnArgModel
{
    // demo defaults, so the demo only needs the blueprint and agent IDs
    public const string DemoTenantId = "1c3c6cea-fcbd-4681-85e1-74fb74b6863e";
    public const string DemoSignInClientId = "29169461-2363-4b3c-be2f-17365ab41529";
    public const string DemoDomain = "Aaron.DevAgent";
    public const string DefaultImage = "mcr.microsoft.com/azure-cli:latest";

    [Option(
        "BlueprintAppId",
        Required = true,
        HelpText = "App (client) ID of the agent identity blueprint you own"
    )]
    public string BlueprintAppId { get; set; } = "";

    [Option(
        "AgentAppId",
        Required = true,
        HelpText = "App (client) ID of the agent identity the container runs as"
    )]
    public string AgentAppId { get; set; } = "";

    [Option(
        "TenantId",
        Required = false,
        Default = DemoTenantId,
        HelpText = "Directory (tenant) ID that holds the blueprint"
    )]
    public string TenantId { get; set; } = DemoTenantId;

    [Option(
        "SignInClientId",
        Required = false,
        Default = DemoSignInClientId,
        HelpText = "App (client) ID of a single-tenant app registration in that tenant, consented "
            + "for the AgentIdentityBlueprint.Read.All and AgentIdentityBlueprint.AddRemoveCreds.All "
            + "delegated Graph permissions"
    )]
    public string SignInClientId { get; set; } = DemoSignInClientId;

    [Option(
        'd',
        "Domain",
        Required = false,
        Default = DemoDomain,
        HelpText = "Domain registered in EZCA; the certificate is issued for <name>.<domain>"
    )]
    public string Domain { get; set; } = DemoDomain;

    [Option(
        "caid",
        Required = false,
        HelpText = "ID of the CA to issue from (default: the only CA you can issue from)"
    )]
    public string? CaId { get; set; }

    [Option(
        'e',
        "EZCAInstance",
        Required = false,
        Default = "https://portal.ezca.io/",
        HelpText = "EZCA instance url"
    )]
    public string EZCAUrl { get; set; } = "https://portal.ezca.io/";

    [Option(
        'n',
        "Name",
        Required = false,
        HelpText = "Container name: lowercase letters, digits and hyphens (default: keytos-agent-<random>)"
    )]
    public string? ContainerName { get; set; }

    [Option("Image", Required = false, Default = DefaultImage, HelpText = "Container image to run")]
    public string Image { get; set; } = DefaultImage;

    [Option(
        'v',
        "Validity",
        Required = false,
        Default = 1,
        HelpText = "Validity of the blueprint certificate in days"
    )]
    public int ValidityDays { get; set; } = 1;

    // returns the first problem with the options, or null when they're usable
    public string? Validate()
    {
        string? validationError =
            AgentInputValidation.ValidateGuid("--BlueprintAppId", BlueprintAppId)
            ?? AgentInputValidation.ValidateGuid("--AgentAppId", AgentAppId)
            ?? AgentInputValidation.ValidateGuid("--TenantId", TenantId)
            ?? AgentInputValidation.ValidateGuid("--SignInClientId", SignInClientId)
            ?? AgentInputValidation.ValidateDnsDomain("--Domain", Domain)
            ?? AgentInputValidation.ValidateContainerName("--Name", ContainerName)
            ?? AgentInputValidation.ValidateContainerImage("--Image", Image);
        if (validationError is not null)
        {
            return validationError;
        }
        if (string.Equals(BlueprintAppId, AgentAppId, StringComparison.OrdinalIgnoreCase))
        {
            return "--AgentAppId must be the agent identity's app ID, not the blueprint's.";
        }
        if (CaId is not null)
        {
            string? caIdError = AgentInputValidation.ValidateGuid("--caid", CaId);
            if (caIdError is not null)
            {
                return caIdError;
            }
        }
        if (ValidityDays <= 0)
        {
            return "--Validity must be a positive number of days.";
        }
        return null;
    }
}
