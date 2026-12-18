using System.Xml;
using DotNetCertAuthSample.Managers;
using DotNetCertAuthSample.Models;
using DotNetCertAuthSample.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DotNetCertAuthSample.Test;

public class ScepUrlNormalizationTests
{
    [Theory]
    [InlineData(
        "https://portal.ezca.io/api/SCEP/PKCS7/Static/sub/ca/usa/cgi-bin",
        "https://portal.ezca.io/api/SCEP/Static/sub/ca/usa/cgi-bin"
    )]
    [InlineData(
        "https://portal.ezca.io/api/scep/pkcs7/static/sub/ca/usa/cgi-bin",
        "https://portal.ezca.io/api/SCEP/Static/sub/ca/usa/cgi-bin"
    )]
    public void Normalize_Rewrites_The_Pkcs7_Static_Endpoint(string input, string expected)
    {
        Assert.Equal(expected, CertificateManager.NormalizeScepUrl(input));
    }

    [Theory]
    [InlineData("https://portal.ezca.io/api/SCEP/Static/sub/ca/usa/cgi-bin")]
    [InlineData("https://portal.ezca.io/api/SCEP/Dynamic/sub/ca/usa/cgi-bin")]
    [InlineData("https://scep.contoso.com/cgi-bin")]
    public void Normalize_Leaves_Other_Urls_Alone(string input)
    {
        Assert.Equal(input, CertificateManager.NormalizeScepUrl(input));
    }

    [Fact]
    public void Normalize_Only_Rewrites_The_Path()
    {
        // A query string carrying the same text is not an endpoint spelling, and rewriting it
        // would corrupt the request.
        const string url =
            "https://portal.ezca.io/api/SCEP/Static/cgi-bin?next=/api/SCEP/PKCS7/Static/x";

        Assert.Equal(url, CertificateManager.NormalizeScepUrl(url));
    }

    [Fact]
    public void Normalize_Leaves_A_Host_That_Reads_Like_The_Segment_Alone()
    {
        const string url = "https://scep-pkcs7-static.contoso.com/api/SCEP/Static/cgi-bin";

        Assert.Equal(url, CertificateManager.NormalizeScepUrl(url));
    }
}

public class PemToDerTests
{
    [Fact]
    public void PemToDer_Strips_Armor_And_Line_Breaks()
    {
        byte[] expected = [1, 2, 3, 4, 5];
        string pem =
            "-----BEGIN NEW CERTIFICATE REQUEST-----\r\n"
            + Convert.ToBase64String(expected)
            + "\r\n-----END NEW CERTIFICATE REQUEST-----\r\n";

        Assert.Equal(expected, CertificateManager.PemToDer(pem));
    }

    [Fact]
    public void A_Re_Armored_Request_Carries_The_Standard_Label_And_The_Same_Bytes()
    {
        // What is sent and what the attestation hashes have to be the same DER, and CertEnroll's
        // own "NEW CERTIFICATE REQUEST" label is not what the contract promises.
        byte[] der = Enumerable.Range(0, 64).Select(value => (byte)value).ToArray();

        string pem = CertificateManager.ToStandardCsrPem(der);

        Assert.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", pem);
        Assert.Contains("-----END CERTIFICATE REQUEST-----", pem);
        Assert.DoesNotContain("NEW CERTIFICATE REQUEST", pem);
        Assert.Equal(der, CertificateManager.PemToDer(pem));
    }

    [Fact]
    public void A_CertEnroll_Armored_Request_Round_Trips_Through_Re_Armoring()
    {
        byte[] der = [1, 2, 3, 4, 5, 6, 7, 8];
        string certEnrollArmor = string.Join(
            (char)10,
            "-----BEGIN NEW CERTIFICATE REQUEST-----",
            Convert.ToBase64String(der),
            "-----END NEW CERTIFICATE REQUEST-----"
        );

        byte[] roundTripped = CertificateManager.PemToDer(
            CertificateManager.ToStandardCsrPem(CertificateManager.PemToDer(certEnrollArmor))
        );

        Assert.Equal(der, roundTripped);
    }

    [Fact]
    public void PemToDer_Reads_A_Body_Split_Over_Several_Lines()
    {
        byte[] expected = Enumerable.Range(0, 200).Select(value => (byte)value).ToArray();
        string body = Convert.ToBase64String(expected, Base64FormattingOptions.InsertLineBreaks);
        string pem =
            $"-----BEGIN CERTIFICATE REQUEST-----\n{body}\n-----END CERTIFICATE REQUEST-----";

        Assert.Equal(expected, CertificateManager.PemToDer(pem));
    }
}

public class KeyProvidersTests
{
    [Fact]
    public void Device_Certificates_Default_To_The_Tpm_On_Windows_Only()
    {
        string provider = KeyProviders.DefaultForDeviceCertificate();

        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(KeyProviders.PlatformCrypto, provider);
        }
        else
        {
            // Linux and macOS build the request with BouncyCastle, which has no provider name.
            Assert.Equal(string.Empty, provider);
        }
    }

    [Fact]
    public void A_Provider_The_Caller_Named_Never_Falls_Back()
    {
        Assert.Null(KeyProviders.FallbackFor(KeyProviders.PlatformCrypto, true));
    }

    [Fact]
    public void Only_The_Tpm_Default_Falls_Back()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Null(KeyProviders.FallbackFor(KeyProviders.PlatformCrypto, false));
            return;
        }

        Assert.Equal(
            KeyProviders.SoftwareKeyStorage,
            KeyProviders.FallbackFor(KeyProviders.PlatformCrypto, false)
        );
        Assert.Null(KeyProviders.FallbackFor(KeyProviders.SoftwareKeyStorage, false));
        Assert.Null(KeyProviders.FallbackFor(KeyProviders.LegacyCsp, false));
    }
}

public class EnrollmentConfigServiceTests
{
    [Fact]
    public void Config_Path_Is_Machine_Wide_For_This_Platform()
    {
        string path = new EnrollmentConfigService().ResolvePath(null);

        Assert.EndsWith("enrollment.json", path);
        if (OperatingSystem.IsWindows())
        {
            Assert.Contains("Keytos", path);
        }
        else if (OperatingSystem.IsMacOS())
        {
            Assert.StartsWith("/Library", path);
        }
        else
        {
            // The scheduled job runs as root, so the file does not belong in a user profile.
            Assert.StartsWith("/etc", path);
        }
    }

    [Fact]
    public void An_Explicit_Path_Wins_Over_The_Default()
    {
        string requested = Path.Combine(Path.GetTempPath(), "ezca-enrollment-test.json");

        Assert.Equal(
            Path.GetFullPath(requested),
            new EnrollmentConfigService().ResolvePath(requested)
        );
    }

    [Fact]
    public void Saved_Settings_Survive_A_Round_Trip()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ezca-enrollment-{Guid.NewGuid():N}.json");
        EnrollmentConfigService service = new();
        try
        {
            service.Save(
                new EnrollmentConfig
                {
                    Url = ProfileUrl,
                    LastIssuedThumbprint = "ABCDEF",
                    LastIssuedUrl = OtherProfileUrl,
                },
                path,
                NullLogger.Instance
            );

            EnrollmentConfig loaded = service.Load(path, NullLogger.Instance);

            Assert.Equal(ProfileUrl, loaded.Url);
            Assert.Equal("ABCDEF", loaded.LastIssuedThumbprint);
            Assert.Equal(OtherProfileUrl, loaded.LastIssuedUrl);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void A_File_From_An_Earlier_Build_With_A_Mode_Still_Loads()
    {
        // Earlier builds also saved how to attest; the setting is gone, and an old file has to
        // keep working rather than stopping the scheduled task.
        string path = Path.Combine(Path.GetTempPath(), $"ezca-enrollment-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(
                path,
                "{\"url\":\"" + ProfileUrl + "\",\"mode\":\"kerberos\",\"spn\":\"HTTP/x\"}"
            );

            EnrollmentConfig loaded = new EnrollmentConfigService().Load(path, NullLogger.Instance);

            Assert.Equal(ProfileUrl, loaded.Url);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void A_Missing_File_Reads_As_Empty_Rather_Than_Throwing()
    {
        EnrollmentConfig loaded = new EnrollmentConfigService().Load(
            Path.Combine(Path.GetTempPath(), $"ezca-missing-{Guid.NewGuid():N}.json"),
            NullLogger.Instance
        );

        Assert.Null(loaded.Url);
    }

    [Fact]
    public void The_Command_Line_Url_Wins_Over_The_Saved_One()
    {
        EnrollArgModel values = new() { Url = "https://from-command-line.example.com" };

        EnrollmentConfigService.ApplyTo(
            values,
            new EnrollmentConfig { Url = "https://from-file.example.com" }
        );

        Assert.Equal("https://from-command-line.example.com", values.Url);
    }

    [Fact]
    public void The_Saved_Url_Fills_In_When_None_Was_Passed()
    {
        EnrollArgModel values = new();

        EnrollmentConfigService.ApplyTo(
            values,
            new EnrollmentConfig { Url = "https://from-file.example.com" }
        );

        Assert.Equal("https://from-file.example.com", values.Url);
    }

    [Fact]
    public void A_Certificate_From_Another_Profile_Is_Not_Taken_For_This_Ones()
    {
        EnrollmentConfig config = new()
        {
            Url = ProfileUrl,
            LastIssuedThumbprint = "ABCDEF",
            LastIssuedUrl = OtherProfileUrl,
        };

        Assert.False(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    [Fact]
    public void Saving_Another_Url_Over_A_File_From_An_Earlier_Build_Keeps_Where_Its_Certificate_Came_From()
    {
        // A file from before the issuing URL was recorded, with the certificate the old profile
        // issued, as the installer finds it when it is run again with another profile's URL.
        EnrollmentConfig config = new() { Url = OtherProfileUrl, LastIssuedThumbprint = "ABCDEF" };

        EnrollmentConfigService.SaveUrl(config, ProfileUrl);

        Assert.Equal(ProfileUrl, config.Url);
        Assert.Equal(OtherProfileUrl, config.LastIssuedUrl);
        Assert.False(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    [Fact]
    public void A_Switched_Device_Keeps_Enrolling_Until_The_New_Profile_Issues_And_Then_Stops()
    {
        // The installer run again with another profile's URL, over a file from an earlier build.
        EnrollmentConfig config = new() { Url = OtherProfileUrl, LastIssuedThumbprint = "ABCDEF" };
        EnrollmentConfigService.SaveUrl(config, ProfileUrl);

        // An enrollment that fails leaves the old certificate recorded, so the next run tries again.
        Assert.False(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));

        EnrollmentConfigService.RecordIssuedCertificate(config, ProfileUrl, "FEDCBA", "CN=device");

        // Once the new profile has issued, the daily run has nothing to do.
        Assert.True(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
        Assert.Equal(ProfileUrl, config.LastIssuedUrl);
        Assert.Equal("FEDCBA", config.LastIssuedThumbprint);
    }

    [Fact]
    public void An_Ad_Hoc_Enrollment_From_Another_Url_Does_Not_Repoint_The_Device()
    {
        EnrollmentConfig config = new() { Url = ProfileUrl, LastIssuedThumbprint = "ABCDEF" };

        EnrollmentConfigService.RecordIssuedCertificate(
            config,
            OtherProfileUrl,
            "FEDCBA",
            "CN=device"
        );

        Assert.Equal(ProfileUrl, config.Url);
        Assert.False(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    [Fact]
    public void Saving_A_Url_Keeps_A_Recorded_Origin()
    {
        // After an ad-hoc enrollment from the other profile, saving that profile's URL makes the
        // certificate it issued current; overwriting its origin with the old URL would not.
        EnrollmentConfig config = new()
        {
            Url = ProfileUrl,
            LastIssuedThumbprint = "ABCDEF",
            LastIssuedUrl = OtherProfileUrl,
        };

        EnrollmentConfigService.SaveUrl(config, OtherProfileUrl);

        Assert.Equal(OtherProfileUrl, config.LastIssuedUrl);
        Assert.True(EnrollmentConfigService.WasLastCertificateIssuedFor(config, OtherProfileUrl));
    }

    [Fact]
    public void A_Hand_Enrolled_Device_Keeps_The_Url_It_Enrolled_With()
    {
        EnrollmentConfig config = new();

        EnrollmentConfigService.RecordIssuedCertificate(config, ProfileUrl, "FEDCBA", "CN=device");

        Assert.Equal(ProfileUrl, config.Url);
        Assert.True(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    [Fact]
    public void A_File_From_An_Earlier_Build_Is_Taken_To_Be_From_Its_Saved_Url()
    {
        // Upgrading the client must not make every device enroll again.
        EnrollmentConfig config = new() { Url = ProfileUrl, LastIssuedThumbprint = "ABCDEF" };

        Assert.True(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    [Fact]
    public void Saving_The_Same_Url_Again_Keeps_The_Certificate_Current()
    {
        EnrollmentConfig config = new() { Url = ProfileUrl, LastIssuedThumbprint = "ABCDEF" };

        EnrollmentConfigService.SaveUrl(config, ProfileUrl);

        Assert.True(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    [Fact]
    public void Saving_A_Url_Before_Any_Certificate_Records_No_Origin()
    {
        EnrollmentConfig config = new() { Url = OtherProfileUrl };

        EnrollmentConfigService.SaveUrl(config, ProfileUrl);

        Assert.Equal(ProfileUrl, config.Url);
        Assert.Null(config.LastIssuedUrl);
    }

    [Fact]
    public void A_Certificate_Of_Unknown_Origin_Counts_As_Current()
    {
        EnrollmentConfig config = new() { LastIssuedThumbprint = "ABCDEF" };

        Assert.True(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    [Theory]
    [InlineData(ProfileUrl + "/")]
    [InlineData(" " + ProfileUrl + " ")]
    [InlineData(
        "HTTPS://PORTAL.EZCA.IO/api/enroll/device/"
            + "11111111-1111-1111-1111-111111111111/"
            + "22222222-2222-2222-2222-222222222222/"
            + "33333333-3333-3333-3333-333333333333"
    )]
    public void The_Same_Profile_Spelled_Differently_Is_The_Same_Url(string sameProfileUrl)
    {
        EnrollmentConfig config = new()
        {
            Url = ProfileUrl,
            LastIssuedThumbprint = "ABCDEF",
            LastIssuedUrl = sameProfileUrl,
        };

        Assert.True(EnrollmentConfigService.WasLastCertificateIssuedFor(config, ProfileUrl));
    }

    private const string ProfileUrl =
        "https://portal.ezca.io/api/enroll/device/"
        + "11111111-1111-1111-1111-111111111111/"
        + "22222222-2222-2222-2222-222222222222/"
        + "33333333-3333-3333-3333-333333333333";

    private const string OtherProfileUrl =
        "https://portal.ezca.io/api/enroll/device/"
        + "11111111-1111-1111-1111-111111111111/"
        + "44444444-4444-4444-4444-444444444444/"
        + "55555555-5555-5555-5555-555555555555";
}

public class EnrollmentTaskDefinitionTests
{
    [Fact]
    public void The_Task_File_Is_Utf16_So_Schtasks_Can_Register_It()
    {
        // The installer registers the task with schtasks.exe /XML, which refuses a UTF-8 file as
        // malformed, so a checkout that turned it back into UTF-8 would fail every install.
        byte[] taskFileBytes = File.ReadAllBytes(FindTaskFile());

        Assert.True(
            taskFileBytes.Length > 2 && taskFileBytes[0] == 0xFF && taskFileBytes[1] == 0xFE,
            "EnrollmentTask.xml must be checked out as UTF-16 LE with a byte order mark; "
                + "see .gitattributes"
        );
        XmlDocument taskDocument = new();
        using (MemoryStream taskFileStream = new(taskFileBytes))
        {
            taskDocument.Load(taskFileStream);
        }

        Assert.Equal("Task", taskDocument.DocumentElement?.LocalName);
        Assert.Equal(
            "UTF-16",
            (taskDocument.FirstChild as XmlDeclaration)?.Encoding,
            ignoreCase: true
        );
    }

    private static string FindTaskFile()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (directory != null)
        {
            string candidate = Path.Combine(directory.FullName, "Installer", "EnrollmentTask.xml");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new FileNotFoundException(
            "Installer/EnrollmentTask.xml was not found above " + AppContext.BaseDirectory
        );
    }
}

public class DeviceAttestorTests
{
    [Fact]
    public void An_Unavailable_Attestation_Explains_Itself()
    {
        // Whether or not the machine running the tests is joined, the reason has to be something
        // an administrator reading a scheduled task log can act on.
        EntraDeviceAttestor attestor = new(NullLogger.Instance);

        bool isAvailable = attestor.IsAvailable(out string reason);

        Assert.True(
            isAvailable ^ !string.IsNullOrWhiteSpace(reason),
            $"availability {isAvailable} with reason '{reason}'"
        );
    }

    [Fact]
    public void A_Device_Without_A_Registration_Certificate_Is_Not_Available()
    {
        EntraDeviceAttestor attestor = new(NullLogger.Instance, () => null);

        Assert.False(attestor.IsAvailable(out string reason));
        Assert.Contains(OperatingSystem.IsWindows() ? "dsregcmd" : "Entra", reason);
    }

    [Fact]
    public void Entra_Attestation_Is_Never_Offered_Off_Windows()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.False(new EntraDeviceAttestor(NullLogger.Instance).IsAvailable(out string reason));
        Assert.Contains("Entra", reason);
    }
}
