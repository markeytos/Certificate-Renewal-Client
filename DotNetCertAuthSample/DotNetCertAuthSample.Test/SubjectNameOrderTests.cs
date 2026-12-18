using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Managers;
using DotNetCertAuthSample.Services;
using Org.BouncyCastle.Pkcs;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// The order of the subject in requests built on Linux and macOS. A renewal passes the subject of
/// the certificate it renews as .NET prints it, so the request has to encode it back exactly as
/// the certificate has it; and a --SubjectName string has to encode the same way it does through
/// CertEnroll on Windows.
/// </summary>
public class SubjectNameOrderTests
{
    private static byte[] RequestSubject(ICertStoreService service, string subjectName)
    {
        try
        {
            string pem = service.CreateCSR(
                subjectName,
                ["host.contoso.com"],
                2048,
                localStore: false,
                ekus: [],
                KeyProviders.SoftwareKeyStorage
            );
            Pkcs10CertificationRequest request = new(CertificateManager.PemToDer(pem));
            return request.GetCertificationRequestInfo().Subject.GetDerEncoded();
        }
        finally
        {
            service.DiscardPendingRequest();
        }
    }

    public static TheoryData<string> Subjects =>
        new()
        {
            // The usual order, least specific first.
            "C=US|O=Contoso|OU=IT|CN=host.contoso.com",
            // Most specific first, as some CAs issue them.
            "CN=host.contoso.com|O=Contoso|C=US",
            // A value with a comma, which .NET prints quoted.
            "C=US|O=Contoso, Inc.|CN=host.contoso.com",
            "DC=com|DC=contoso|OU=Servers|CN=host.contoso.com",
        };

    /// <summary>Builds a name in exactly the encoded order given, least specific first.</summary>
    private static X500DistinguishedName BuildName(string encodedOrder)
    {
        X500DistinguishedNameBuilder builder = new();
        foreach (string part in encodedOrder.Split('|'))
        {
            string[] pair = part.Split('=', 2);
            switch (pair[0])
            {
                case "C":
                    builder.AddCountryOrRegion(pair[1]);
                    break;
                case "O":
                    builder.AddOrganizationName(pair[1]);
                    break;
                case "OU":
                    builder.AddOrganizationalUnitName(pair[1]);
                    break;
                case "CN":
                    builder.AddCommonName(pair[1]);
                    break;
                case "DC":
                    builder.AddDomainComponent(pair[1]);
                    break;
                default:
                    throw new ArgumentException(pair[0]);
            }
        }
        return builder.Build();
    }

    [Theory]
    [MemberData(nameof(Subjects))]
    public void A_Renewal_Request_Keeps_The_Subject_Of_The_Certificate(string encodedOrder)
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Order CA");
        using X509Certificate2 cert = TestCertificates.IssueLeaf(
            ca,
            BuildName(encodedOrder),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30)
        );

        // This is the string the renewal hands to CreateCSR.
        byte[] subject = RequestSubject(
            new UnifiedCertStoreService(new NoStore()),
            cert.SubjectName.Name
        );

        Assert.Equal(Convert.ToHexString(cert.SubjectName.RawData), Convert.ToHexString(subject));
    }

#if WINDOWS
    [Theory]
    [InlineData("CN=host.contoso.com, OU=IT, O=Contoso, C=US")]
    [InlineData("CN=host.contoso.com,OU=Servers,DC=contoso,DC=com")]
    public void A_Subject_Name_Encodes_The_Same_As_On_Windows(string subjectName)
    {
        byte[] windows = RequestSubject(
            new WindowsCertService(new UnifiedStoreService()),
            subjectName
        );
        byte[] unified = RequestSubject(new UnifiedCertStoreService(new NoStore()), subjectName);

        Assert.Equal(Convert.ToHexString(windows), Convert.ToHexString(unified));
    }
#endif

    private sealed class NoStore : IStoreService
    {
        public X509Certificate2Collection FindCertificatesBySubject(
            string subjectName,
            bool localStore,
            string? password = null
        ) => throw new NotSupportedException();

        public X509Certificate2Collection GetAllCertificatesInStore(
            bool localStore,
            string? password = null
        ) => throw new NotSupportedException();

        public X509Certificate2Collection FindCertificatesByTemplate(
            string templateName,
            bool localStore,
            string? password = null
        ) => throw new NotSupportedException();

        public X509Certificate2Collection FindCertificatesByIssuer(
            string issuerName,
            bool localStore,
            string? password = null
        ) => throw new NotSupportedException();

        public void RemoveCertificateFromStore(X509Certificate2 certificate, bool localStore) =>
            throw new NotSupportedException();

        public void WriteCertificateWithPrivateKeyToStore(
            X509Certificate2 certificate,
            bool localStore,
            string? password = null
        ) => throw new NotSupportedException();
    }
}
