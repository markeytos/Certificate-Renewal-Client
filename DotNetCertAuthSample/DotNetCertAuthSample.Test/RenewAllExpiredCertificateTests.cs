using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Managers;
using DotNetCertAuthSample.Models;
using DotNetCertAuthSample.Services;
using EZCAClient.Models;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Offline unit tests for how renewAll treats a certificate that has already expired. EZCA refuses
/// to renew an expired certificate, so renewAll must not create a key and call EZCA for one.
/// </summary>
public class RenewAllExpiredCertificateTests
{
    private const string IssuingCASubjectKey = "0A1B2C3D";

    private static X509Certificate2 CreateExpiredCertificate()
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=expired.renewall.test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-40),
            DateTimeOffset.UtcNow.AddDays(-5)
        );
    }

    private static async Task<int> RunRenewAllAsync(
        RecordingCertStoreService certStoreService,
        InMemorySettingsService settingsService
    )
    {
        CertificateManager certificateManager = new(
            certStoreService,
            new UnusedSystemInfoService(),
            settingsService
        );
        RenewAllArgModel renewAllArguments = new();
        renewAllArguments.authoritySubjectKeys = IssuingCASubjectKey;
        certificateManager.InitializeManager(renewAllArguments);
        return await certificateManager.CallCertActionAsync();
    }

    [Fact]
    public async Task RenewAll_Fails_Without_Renewing_An_Expired_Certificate_It_Never_Rotated()
    {
        using X509Certificate2 expiredCertificate = CreateExpiredCertificate();
        RecordingCertStoreService certStoreService = new([expiredCertificate]);
        InMemorySettingsService settingsService = new(new SettingsModel());

        int exitCode = await RunRenewAllAsync(certStoreService, settingsService);

        Assert.Equal(1, exitCode);
        Assert.Equal(0, certStoreService.CreateCSRCallCount);
        Assert.Equal(0, settingsService.SaveCallCount);
    }

    [Fact]
    public async Task RenewAll_Skips_An_Expired_Certificate_It_Already_Rotated()
    {
        using X509Certificate2 expiredCertificate = CreateExpiredCertificate();
        RecordingCertStoreService certStoreService = new([expiredCertificate]);
        SettingsModel settings = new();
        settings.RotatedCertificates.Add(
            new(expiredCertificate.Thumbprint, expiredCertificate.NotAfter)
        );
        InMemorySettingsService settingsService = new(settings);

        int exitCode = await RunRenewAllAsync(certStoreService, settingsService);

        Assert.Equal(0, exitCode);
        Assert.Equal(0, certStoreService.CreateCSRCallCount);
    }

    private sealed class RecordingCertStoreService(List<X509Certificate2> issuedCertificates)
        : ICertStoreService
    {
        public int CreateCSRCallCount { get; private set; }

        public string CreateCSR(
            string subjectName,
            List<string> sans,
            int keylength,
            bool localStore,
            List<string> ekus,
            string keyProvider = "",
            X509KeyUsageFlags? keyUsageFlags = null,
            bool makePrivateKeyExportable = false,
            HashAlgorithmName? hashAlgorithm = null,
            string? challengePassword = null
        )
        {
            CreateCSRCallCount++;
            throw new InvalidOperationException("renewAll tried to renew the certificate.");
        }

        public void DiscardPendingRequest() { }

        public X509Certificate2? GetCertificateByThumbprint(
            string thumbprint,
            bool localStore,
            string? password = null
        )
        {
            throw new NotSupportedException();
        }

        public List<X509Certificate2> GetCertificatesIssuedByCaSki(string caSki, bool localStore)
        {
            return issuedCertificates;
        }

        public RSA ConvertToDotnetRSA(RsaPrivateCrtKeyParameters rsaParams)
        {
            throw new NotSupportedException();
        }

        public void InstallCertificate(
            X509Certificate2 cert,
            bool localStore,
            string? password = null
        )
        {
            throw new NotSupportedException();
        }

        public void InstallCertificateWithPrivateKey(
            X509Certificate2 certificate,
            bool localStore,
            string? password = null
        )
        {
            throw new NotSupportedException();
        }

        public X509Certificate2 GetCertFromStore(
            string subjectName,
            bool localStore,
            string issuerName = "",
            string templateName = "",
            string? password = null
        )
        {
            throw new NotSupportedException();
        }

        public X509Certificate2 AddPrivateKeyToCertificate(
            X509Certificate2 certificate,
            bool localStore
        )
        {
            throw new NotSupportedException();
        }
    }

    private sealed class InMemorySettingsService(SettingsModel settings) : ISettingsService
    {
        public int SaveCallCount { get; private set; }

        public SettingsModel GetSettings(ILogger logger)
        {
            return settings;
        }

        public void SaveSettings(SettingsModel savedSettings, ILogger? logger)
        {
            SaveCallCount++;
        }
    }

    private sealed class UnusedSystemInfoService : ISystemInfoService
    {
        public string? GetComputerDistinguishedName(string computerName)
        {
            throw new NotSupportedException();
        }

        public void SetRDPCertificate(string thumbprint)
        {
            throw new NotSupportedException();
        }

        public APIResultModel CheckIfRDPCertAndRenew(
            string oldCertThumbprint,
            string newCertThumbprint
        )
        {
            throw new NotSupportedException();
        }

        public APIResultModel SetIISCertificate(string thumbprint, string? siteName)
        {
            throw new NotSupportedException();
        }

        public APIResultModel CheckIfIISCertAndRenew(
            string oldCertThumbprint,
            string newCertThumbprint
        )
        {
            throw new NotSupportedException();
        }
    }
}
