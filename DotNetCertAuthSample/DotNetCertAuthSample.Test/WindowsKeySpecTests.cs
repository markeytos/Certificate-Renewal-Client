#if WINDOWS
using DotNetCertAuthSample.Managers;
using DotNetCertAuthSample.Services;
using Org.BouncyCastle.Pkcs;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// The key spec CertEnroll gives the key behind a request. Schannel will not use an AT_SIGNATURE
/// key from a legacy CSP as a server credential, so a certificate built on one cannot serve LDAPS,
/// RDP or IIS (System event 36886). Only a key CertEnroll actually created shows what it did, so
/// these create a real key in the current user's store and only run on Windows.
/// </summary>
[Collection("WindowsCertEnroll")]
public class WindowsKeySpecTests
{
    private const string SchannelCsp = "Microsoft RSA SChannel Cryptographic Provider";

    // The Win32 key spec values: CNG keys have none.
    private const int AtNone = 0;
    private const int AtKeyExchange = 1;

    private static int? CreateKey(string keyProvider)
    {
        WindowsCertService service = new(new UnifiedStoreService());
        try
        {
            string pem = service.CreateCSR(
                "CN=dc01.contoso.com",
                ["dc01.contoso.com"],
                2048,
                localStore: false,
                ekus: ["1.3.6.1.5.5.7.3.1"],
                keyProvider
            );
            Assert.True(new Pkcs10CertificationRequest(CertificateManager.PemToDer(pem)).Verify());
            return service.PendingKeySpec;
        }
        finally
        {
            // Nothing installs a response here, so the key container has to be removed.
            service.DiscardPendingRequest();
        }
    }

    [Theory]
    [InlineData(KeyProviders.LegacyCsp)]
    [InlineData(SchannelCsp)]
    public void A_Legacy_Csp_Key_Is_A_Key_Exchange_Key(string keyProvider)
    {
        Assert.Equal(AtKeyExchange, CreateKey(keyProvider));
    }

    [Fact]
    public void A_Cng_Key_Has_No_Key_Spec()
    {
        Assert.Equal(AtNone, CreateKey(KeyProviders.SoftwareKeyStorage));
    }

    /// <summary>
    /// renewAll names no provider. CertEnroll creates such a key in the software KSP, and its
    /// renewed keys must stay there rather than move to the legacy CSP.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void A_Missing_Provider_Means_The_Software_Ksp(string? keyProvider)
    {
        WindowsCertService service = new(new UnifiedStoreService());
        try
        {
            service.CreateCSR(
                "CN=dc01.contoso.com",
                ["dc01.contoso.com"],
                2048,
                localStore: false,
                ekus: ["1.3.6.1.5.5.7.3.1"],
                keyProvider!
            );
            Assert.Equal(AtNone, service.PendingKeySpec);
            Assert.Equal(KeyProviders.SoftwareKeyStorage, service.PendingProviderName);
        }
        finally
        {
            service.DiscardPendingRequest();
        }
    }

    [Theory]
    [InlineData("Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider")]
    [InlineData("Microsoft Base DSS Cryptographic Provider")]
    [InlineData("Microsoft DH SChannel Cryptographic Provider")]
    public void A_Legacy_Csp_That_Cannot_Make_An_Rsa_Key_Is_Refused(string keyProvider)
    {
        ArgumentException ex = Assert.Throws<ArgumentException>(() => CreateKey(keyProvider));
        Assert.Contains(keyProvider, ex.Message);
        Assert.Contains("cannot create an RSA key exchange key", ex.Message);
    }

    [Fact]
    public void An_Unknown_Provider_Is_Named_In_The_Error()
    {
        ArgumentException ex = Assert.Throws<ArgumentException>(() =>
            CreateKey("Contoso Imaginary Provider")
        );
        Assert.Contains("Contoso Imaginary Provider", ex.Message);
        Assert.Contains("is not installed", ex.Message);
    }
}
#endif
