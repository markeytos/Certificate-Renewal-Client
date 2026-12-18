using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Services;
using Org.BouncyCastle.Crypto.Parameters;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// A certificate store for driving CertificateManager offline. It hands out the certificates it
/// was given and records the request a renewal builds, then stops the renewal there by throwing,
/// so nothing ever reaches EZCA.
/// </summary>
internal class RecordingCertStoreServiceBase(List<X509Certificate2>? certificates = null)
    : ICertStoreService
{
    public List<string> RequestedKeyProviders { get; } = [];

    /// <summary>Every request built and every discard, in order.</summary>
    public List<string> Events { get; } = [];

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
        RequestedKeyProviders.Add(keyProvider);
        Events.Add($"request:{keyProvider}");
        throw new InvalidOperationException("Stopped before contacting EZCA.");
    }

    public RSA ConvertToDotnetRSA(RsaPrivateCrtKeyParameters rsaParams) =>
        throw new NotSupportedException();

    public void DiscardPendingRequest()
    {
        Events.Add("discard");
    }

    public void InstallCertificate(
        X509Certificate2 cert,
        bool localStore,
        string? password = null
    ) => throw new NotSupportedException();

    public void InstallCertificateWithPrivateKey(
        X509Certificate2 certificate,
        bool localStore,
        string? password = null
    ) => throw new NotSupportedException();

    public X509Certificate2 GetCertFromStore(
        string subjectName,
        bool localStore,
        string issuerName = "",
        string templateName = "",
        string? password = null
    ) => (certificates ?? []).Single();

    public List<X509Certificate2> GetCertificatesIssuedByCaSki(string caSki, bool localStore) =>
        certificates ?? [];

    public X509Certificate2? GetCertificateByThumbprint(
        string thumbprint,
        bool localStore,
        string? password = null
    ) => throw new NotSupportedException();

    public X509Certificate2 AddPrivateKeyToCertificate(
        X509Certificate2 certificate,
        bool localStore
    ) => throw new NotSupportedException();
}
