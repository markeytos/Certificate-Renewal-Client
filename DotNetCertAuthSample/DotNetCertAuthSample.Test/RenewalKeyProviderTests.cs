using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Managers;
using DotNetCertAuthSample.Models;
using DotNetCertAuthSample.Services;
using EZCAClient.Models;
using Microsoft.Extensions.Logging;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Which key provider a renewal creates the new key in. Unless the caller names one, it is the
/// provider holding the key being replaced, so a TPM or KSP backed certificate does not quietly
/// move to the legacy software CSP on its next renewal.
/// </summary>
public class RenewalKeyProviderTests
{
    [Theory]
    [InlineData(null, false, KeyProviders.LegacyCsp)]
    [InlineData("", false, KeyProviders.LegacyCsp)]
    [InlineData(KeyProviders.PlatformCrypto, false, KeyProviders.PlatformCrypto)]
    [InlineData(KeyProviders.SoftwareKeyStorage, false, KeyProviders.SoftwareKeyStorage)]
    [InlineData(KeyProviders.LegacyCsp, true, KeyProviders.LegacyCsp)]
    [InlineData(KeyProviders.SoftwareKeyStorage, true, KeyProviders.SoftwareKeyStorage)]
    // A TPM key cannot be exported, so a renewal that has to write a PFX moves to software CNG.
    [InlineData(KeyProviders.PlatformCrypto, true, KeyProviders.SoftwareKeyStorage)]
    [InlineData("microsoft platform crypto provider", false, KeyProviders.PlatformCrypto)]
    // Other CSPs and hardware that may want a PIN or refuse the key get the command's default.
    [InlineData("Microsoft RSA SChannel Cryptographic Provider", false, KeyProviders.LegacyCsp)]
    [InlineData(
        "Microsoft Enhanced RSA and AES Cryptographic Provider",
        false,
        KeyProviders.LegacyCsp
    )]
    [InlineData("Microsoft Smart Card Key Storage Provider", false, KeyProviders.LegacyCsp)]
    [InlineData("Contoso HSM Key Storage Provider", true, KeyProviders.LegacyCsp)]
    public void ForRenewal_Keeps_Tpm_And_Ksp_Keys_And_Defaults_The_Rest(
        string? current,
        bool exportable,
        string expected
    )
    {
        Assert.Equal(
            expected,
            KeyProviders.ForRenewal(current, exportable, KeyProviders.LegacyCsp)
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData(KeyProviders.LegacyCsp)]
    [InlineData("Microsoft Smart Card Key Storage Provider")]
    public void ForRenewal_Uses_The_Default_It_Is_Given(string? current)
    {
        Assert.Equal(
            KeyProviders.SoftwareKeyStorage,
            KeyProviders.ForRenewal(current, false, KeyProviders.SoftwareKeyStorage)
        );
    }

    /// <summary>
    /// renewAll used to name no provider, and CertEnroll then creates the key in the software
    /// KSP; renew's --KeyProvider defaulted to the legacy CSP. Each keeps its own default.
    /// </summary>
    [Fact]
    public void Each_Command_Keeps_Its_Previous_Default()
    {
        Assert.Equal(KeyProviders.SoftwareKeyStorage, KeyProviders.RenewAllDefault);
        Assert.Equal(KeyProviders.LegacyCsp, KeyProviders.RenewDefault);
    }

    /// <summary>
    /// A certificate near the end of its life whose key lives in the software KSP: an ephemeral
    /// CNG key reports that provider, which is all the renewal reads.
    /// </summary>
    private static X509Certificate2 CreateDueCertificateWithCngKey()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Provider CA");
        return TestCertificates.IssueLeaf(
            ca,
            "provider.renewal.test",
            DateTimeOffset.UtcNow.AddDays(-90),
            DateTimeOffset.UtcNow.AddDays(3)
        );
    }

    /// <summary>
    /// The provider a renewal should ask for: on Windows the one holding the test key (the
    /// software KSP); elsewhere keys live in no named provider, so the command's default.
    /// </summary>
    private static string ExpectedProviderOf(X509Certificate2 cert, string commandDefault) =>
        OperatingSystem.IsWindows()
            ? KeyProviders.GetKeyProviderName(cert)
                ?? throw new InvalidOperationException("The test key reports no provider.")
            : commandDefault;

    [Fact]
    public void GetKeyProviderName_Reads_The_Provider_Of_A_Cng_Key()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();

        string? provider = KeyProviders.GetKeyProviderName(cert);

        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(KeyProviders.SoftwareKeyStorage, provider);
        }
        else
        {
            Assert.Null(provider);
        }
    }

    [Fact]
    public void GetKeyProviderName_Is_Null_Without_A_Private_Key()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();
        using X509Certificate2 publicOnly = X509CertificateLoader.LoadCertificate(cert.RawData);

        Assert.Null(KeyProviders.GetKeyProviderName(publicOnly));
    }

#if WINDOWS
    [Fact]
    public void GetKeyProviderName_Reads_The_Provider_Of_A_Legacy_Csp_Key()
    {
        CspParameters parameters = new(1, KeyProviders.LegacyCsp)
        {
            KeyContainerName = "ezca-provider-test-" + Guid.NewGuid().ToString("N"),
            KeyNumber = (int)KeyNumber.Exchange,
        };
        using RSACryptoServiceProvider key = new(2048, parameters);
        try
        {
            // The Enhanced CSP cannot sign with SHA-256, so a CA signs the certificate and the
            // CSP key is only attached to it.
            using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Provider CA");
            CertificateRequest request = new(
                "CN=csp.renewal.test",
                key,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );
            using X509Certificate2 issued = request.Create(
                ca,
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddDays(1),
                [1, 2, 3, 4]
            );
            using X509Certificate2 cert = issued.CopyWithPrivateKey(key);

            Assert.Equal(KeyProviders.LegacyCsp, KeyProviders.GetKeyProviderName(cert));
        }
        finally
        {
            key.PersistKeyInCsp = false;
            key.Clear();
        }
    }
#endif

    [Fact]
    public async Task RenewAll_Keeps_The_Key_Provider_Of_The_Certificate_It_Renews()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();
        RecordingCertStoreServiceBase store = new([cert]);
        CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
        manager.InitializeManager(new RenewAllArgModel { authoritySubjectKeys = "0A1B2C3D" });

        await manager.CallCertActionAsync();

        Assert.Equal(
            ExpectedProviderOf(cert, KeyProviders.RenewAllDefault),
            Assert.Single(store.RequestedKeyProviders)
        );
    }

    [Fact]
    public async Task Renew_Keeps_The_Key_Provider_Unless_One_Is_Named()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();
        RecordingCertStoreServiceBase store = new([cert]);
        CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
        manager.InitializeManager(new RenewArgModel { Domain = "provider.renewal.test" });

        await manager.CallCertActionAsync();

        Assert.Equal(
            ExpectedProviderOf(cert, KeyProviders.RenewDefault),
            Assert.Single(store.RequestedKeyProviders)
        );
    }

#if WINDOWS
    /// <summary>
    /// renewAll used to put every renewed key in the software KSP (it named no provider), so a
    /// key in the legacy CSP, which create and createDC use by default, still moves there.
    /// </summary>
    [Fact]
    public async Task RenewAll_Moves_A_Legacy_Csp_Key_To_The_Software_Ksp_As_Before()
    {
        CspParameters parameters = new(1, KeyProviders.LegacyCsp)
        {
            KeyContainerName = "ezca-renewall-csp-test-" + Guid.NewGuid().ToString("N"),
            KeyNumber = (int)KeyNumber.Exchange,
        };
        using RSACryptoServiceProvider key = new(2048, parameters);
        try
        {
            using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Provider CA");
            CertificateRequest request = new(
                "CN=csp.renewall.test",
                key,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );
            using X509Certificate2 issued = request.Create(
                ca,
                DateTimeOffset.UtcNow.AddDays(-90),
                DateTimeOffset.UtcNow.AddDays(3),
                [9, 9, 9, 9]
            );
            using X509Certificate2 cert = issued.CopyWithPrivateKey(key);
            Assert.Equal(KeyProviders.LegacyCsp, KeyProviders.GetKeyProviderName(cert));
            RecordingCertStoreServiceBase store = new([cert]);
            CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
            manager.InitializeManager(new RenewAllArgModel { authoritySubjectKeys = "0A1B2C3D" });

            await manager.CallCertActionAsync();

            Assert.Equal([KeyProviders.SoftwareKeyStorage], store.RequestedKeyProviders);
        }
        finally
        {
            key.PersistKeyInCsp = false;
            key.Clear();
        }
    }

    /// <summary>
    /// A TPM key the renewal chose by itself falls back to the software KSP when the TPM cannot
    /// create the new key, as a device enrollment does. Needs a usable TPM, so it is skipped on
    /// machines without one.
    /// </summary>
    [Fact]
    public async Task Renewing_A_Tpm_Key_Falls_Back_To_Software_When_The_Tpm_Refuses()
    {
        string keyName = "ezca-tpm-renewal-test-" + Guid.NewGuid().ToString("N");
        CngKey tpmKey;
        try
        {
            tpmKey = CngKey.Create(
                CngAlgorithm.Rsa,
                keyName,
                new CngKeyCreationParameters
                {
                    Provider = new CngProvider(KeyProviders.PlatformCrypto),
                    Parameters =
                    {
                        new CngProperty(
                            "Length",
                            BitConverter.GetBytes(2048),
                            CngPropertyOptions.None
                        ),
                    },
                }
            );
        }
        catch (CryptographicException ex)
        {
            Assert.Skip($"No usable TPM: {ex.Message}");
            return;
        }

        try
        {
            using RSACng key = new(tpmKey);
            using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Provider CA");
            CertificateRequest request = new(
                "CN=tpm.renewal.test",
                key,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );
            using X509Certificate2 issued = request.Create(
                ca,
                DateTimeOffset.UtcNow.AddDays(-90),
                DateTimeOffset.UtcNow.AddDays(3),
                [5, 6, 7, 8]
            );
            using X509Certificate2 cert = issued.CopyWithPrivateKey(key);
            Assert.Equal(KeyProviders.PlatformCrypto, KeyProviders.GetKeyProviderName(cert));
            // Every attempt fails in this store, which is what a TPM refusing the key looks like
            // to the renewal.
            RecordingCertStoreServiceBase store = new([cert]);
            CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
            manager.InitializeManager(new RenewArgModel { Domain = "tpm.renewal.test" });

            await manager.CallCertActionAsync();

            Assert.Equal(
                [KeyProviders.PlatformCrypto, KeyProviders.SoftwareKeyStorage],
                store.RequestedKeyProviders
            );
            // The failed attempt's key is released before the retry replaces it.
            Assert.Equal(
                [
                    $"request:{KeyProviders.PlatformCrypto}",
                    "discard",
                    $"request:{KeyProviders.SoftwareKeyStorage}",
                ],
                store.Events.Take(3)
            );
        }
        finally
        {
            tpmKey.Delete();
        }
    }
#endif

    /// <summary>
    /// A key loaded from a PFX lives wherever .NET imported it (the software KSP on Windows),
    /// which says nothing about where the renewed key belongs, so --SourceFile keeps the default.
    /// </summary>
    [Fact]
    public async Task Renewing_From_A_File_Keeps_The_Default_Provider()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();
        string pfxPath = Path.Combine(Path.GetTempPath(), $"ezca-source-{Guid.NewGuid():N}.pfx");
        File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pfx, "Source-Password-1"));
        try
        {
            RecordingCertStoreServiceBase store = new();
            CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
            manager.InitializeManager(
                new RenewArgModel { SourceFile = pfxPath, Password = "Source-Password-1" }
            );

            await manager.CallCertActionAsync();

            Assert.Equal([KeyProviders.LegacyCsp], store.RequestedKeyProviders);
        }
        finally
        {
            File.Delete(pfxPath);
        }
    }

    [Fact]
    public async Task A_Named_Provider_Gets_No_Fallback()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();
        RecordingCertStoreServiceBase store = new([cert]);
        CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
        manager.InitializeManager(
            new RenewArgModel
            {
                Domain = "provider.renewal.test",
                KeyProvider = KeyProviders.PlatformCrypto,
            }
        );

        await manager.CallCertActionAsync();

        Assert.Equal([KeyProviders.PlatformCrypto], store.RequestedKeyProviders);
    }

    [Fact]
    public async Task Renew_Uses_The_Key_Provider_It_Is_Given()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();
        RecordingCertStoreServiceBase store = new([cert]);
        CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
        manager.InitializeManager(
            new RenewArgModel
            {
                Domain = "provider.renewal.test",
                KeyProvider = KeyProviders.PlatformCrypto,
            }
        );

        await manager.CallCertActionAsync();

        Assert.Equal(KeyProviders.PlatformCrypto, Assert.Single(store.RequestedKeyProviders));
    }

    private sealed class EmptySettings : ISettingsService
    {
        public SettingsModel GetSettings(ILogger logger) => new();

        public void SaveSettings(SettingsModel settings, ILogger? logger) { }
    }

    private sealed class NoSystemInfo : ISystemInfoService
    {
        public string? GetComputerDistinguishedName(string computerName) =>
            throw new NotSupportedException();

        public void SetRDPCertificate(string thumbprint) => throw new NotSupportedException();

        public APIResultModel CheckIfRDPCertAndRenew(string oldThumbprint, string newThumbprint) =>
            throw new NotSupportedException();

        public APIResultModel SetIISCertificate(string thumbprint, string? siteName) =>
            throw new NotSupportedException();

        public APIResultModel CheckIfIISCertAndRenew(string oldThumbprint, string newThumbprint) =>
            throw new NotSupportedException();
    }
}
