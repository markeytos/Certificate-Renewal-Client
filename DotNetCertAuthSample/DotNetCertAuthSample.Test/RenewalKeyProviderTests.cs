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
    public void ForRenewal_Keeps_The_Current_Provider(
        string? current,
        bool exportable,
        string expected
    )
    {
        Assert.Equal(expected, KeyProviders.ForRenewal(current, exportable));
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

    private static string ExpectedProviderOf(X509Certificate2 cert) =>
        OperatingSystem.IsWindows()
            ? KeyProviders.GetKeyProviderName(cert)
                ?? throw new InvalidOperationException("The test key reports no provider.")
            : KeyProviders.LegacyCsp;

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

        Assert.Equal(ExpectedProviderOf(cert), Assert.Single(store.RequestedKeyProviders));
    }

    [Fact]
    public async Task Renew_Keeps_The_Key_Provider_Unless_One_Is_Named()
    {
        using X509Certificate2 cert = CreateDueCertificateWithCngKey();
        RecordingCertStoreServiceBase store = new([cert]);
        CertificateManager manager = new(store, new NoSystemInfo(), new EmptySettings());
        manager.InitializeManager(new RenewArgModel { Domain = "provider.renewal.test" });

        await manager.CallCertActionAsync();

        Assert.Equal(ExpectedProviderOf(cert), Assert.Single(store.RequestedKeyProviders));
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
