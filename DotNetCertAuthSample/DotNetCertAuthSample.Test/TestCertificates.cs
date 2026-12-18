using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Throwaway certificates built in memory, so tests never need a CA or a store.
/// </summary>
internal static class TestCertificates
{
    public static X509Certificate2 CreateCa(string commonName)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new(
            $"CN={commonName}",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true)
        );
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false)
        );
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddYears(-2),
            DateTimeOffset.UtcNow.AddYears(5)
        );
    }

    /// <summary>
    /// A leaf with its private key, issued by <paramref name="ca"/> and carrying the CA's key
    /// identifier as its authority key identifier, the way renewAll finds certificates.
    /// </summary>
    public static X509Certificate2 IssueLeaf(
        X509Certificate2 ca,
        X500DistinguishedName subject,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter
    )
    {
        // Not disposed: the returned certificate keeps using this key.
        RSA key = RSA.Create(2048);
        CertificateRequest request = new(
            subject,
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false)
        );
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 issued = request.Create(ca, notBefore, notAfter, serial);
        return issued.CopyWithPrivateKey(key);
    }

    public static X509Certificate2 IssueLeaf(
        X509Certificate2 ca,
        string commonName,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter
    ) => IssueLeaf(ca, new X500DistinguishedName($"CN={commonName}"), notBefore, notAfter);

    public static string GetSubjectKeyIdentifier(X509Certificate2 ca) =>
        ca.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single().SubjectKeyIdentifier!;
}
