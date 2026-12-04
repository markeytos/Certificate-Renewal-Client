using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Managers;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Offline unit tests for the trust decisions made on a SCEP exchange. The
/// response may be signed by the issuing CA itself or by an RA certificate, and
/// the request may be encrypted to either; in every case the certificate only
/// counts when it is, or chains to, the issuing CA the GetCACert operation
/// published.
/// </summary>
public class ScepResponseSignatureTests
{
    private static X509Certificate2 CreateRootCa(string commonName)
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            $"CN={commonName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false)
        );
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(10)
        );
    }

    private static X509Certificate2 CreateSubordinateCa(string commonName, X509Certificate2 issuer)
    {
        RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            $"CN={commonName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false)
        );
        X509Certificate2 issued = request.Create(
            issuer,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(5),
            RandomNumberGenerator.GetBytes(8)
        );
        return issued.CopyWithPrivateKey(rsa);
    }

    /// <summary>
    /// Creates an end entity certificate that can sign a CMS message, i.e. one
    /// that keeps its private key.
    /// </summary>
    private static X509Certificate2 CreateSigningCertificate(
        string commonName,
        X509Certificate2 issuer
    )
    {
        RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            $"CN={commonName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true)
        );
        X509Certificate2 issued = request.Create(
            issuer,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1),
            RandomNumberGenerator.GetBytes(8)
        );
        return issued.CopyWithPrivateKey(rsa);
    }

    /// <summary>
    /// Builds a signed response the way a SCEP server does: a CMS signed over
    /// some payload, encoded and decoded again so that only what travels on the
    /// wire is available to the verification.
    /// </summary>
    private static SignedCms CreateSignedResponse(
        X509Certificate2 signer,
        X509IncludeOption includeOption
    )
    {
        ContentInfo content = new([0x01, 0x02, 0x03, 0x04]);
        SignedCms signedCms = new(content);
        CmsSigner cmsSigner = new(signer) { IncludeOption = includeOption };
        signedCms.ComputeSignature(cmsSigner);
        SignedCms decoded = new();
        decoded.Decode(signedCms.Encode());
        return decoded;
    }

    [Fact]
    public void VerifyScepResponseSignature_SignedByPublishedIssuingCa_Succeeds()
    {
        using X509Certificate2 root = CreateRootCa("Signed By CA Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Signed By CA Issuing CA", root);
        SignedCms response = CreateSignedResponse(issuingCa, X509IncludeOption.EndCertOnly);
        X509Certificate2Collection published = [root, issuingCa];

        CertificateManager.VerifyScepResponseSignature(response, published);
    }

    [Fact]
    public void VerifyScepResponseSignature_SignerNotSentWithResponse_Succeeds()
    {
        // The server signs with the published CA but does not ship the
        // certificate, so it can only be resolved from the GetCACert response.
        using X509Certificate2 root = CreateRootCa("Not Sent Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Not Sent Issuing CA", root);
        SignedCms response = CreateSignedResponse(issuingCa, X509IncludeOption.None);
        X509Certificate2Collection published = [root, issuingCa];

        CertificateManager.VerifyScepResponseSignature(response, published);
    }

    [Fact]
    public void VerifyScepResponseSignature_RaSignerIssuedByPublishedCa_Succeeds()
    {
        using X509Certificate2 root = CreateRootCa("RA Signer Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("RA Signer Issuing CA", root);
        using X509Certificate2 raSigner = CreateSigningCertificate("RA Signer", issuingCa);
        SignedCms response = CreateSignedResponse(raSigner, X509IncludeOption.EndCertOnly);
        X509Certificate2Collection published = [root, issuingCa];

        CertificateManager.VerifyScepResponseSignature(response, published);
    }

    [Fact]
    public void VerifyScepResponseSignature_SignerFromAnotherPki_Throws()
    {
        // The response is correctly signed, but by a certificate that has
        // nothing to do with the CA the SCEP server published.
        using X509Certificate2 root = CreateRootCa("Foreign Signer Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Foreign Signer Issuing CA", root);
        using X509Certificate2 rogueRoot = CreateRootCa("Rogue Root");
        using X509Certificate2 rogueSigner = CreateSigningCertificate("Rogue Signer", rogueRoot);
        SignedCms response = CreateSignedResponse(rogueSigner, X509IncludeOption.ExcludeRoot);
        X509Certificate2Collection published = [root, issuingCa];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.VerifyScepResponseSignature(response, published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    [Fact]
    public void VerifyScepResponseSignature_ImpostorCaSentWithResponse_Throws()
    {
        // A CA certificate that travels with the response must not be able to
        // vouch for itself.
        using X509Certificate2 root = CreateRootCa("Impostor Scenario Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Impostor Scenario CA", root);
        using X509Certificate2 impostorRoot = CreateRootCa("Impostor Root");
        using X509Certificate2 impostor = CreateSubordinateCa("Impostor CA", impostorRoot);
        SignedCms response = CreateSignedResponse(impostor, X509IncludeOption.EndCertOnly);
        X509Certificate2Collection published = [root, issuingCa];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.VerifyScepResponseSignature(response, published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    [Fact]
    public void VerifyScepResponseSignature_RaSignerPublishedButNotSent_Succeeds()
    {
        // An RA based endpoint can publish its signing certificate through
        // GetCACert and leave it out of the response.
        using X509Certificate2 root = CreateRootCa("Published RA Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Published RA Issuing CA", root);
        using X509Certificate2 raSigner = CreateSigningCertificate("Published RA", issuingCa);
        SignedCms response = CreateSignedResponse(raSigner, X509IncludeOption.None);
        X509Certificate2Collection published = [root, issuingCa, raSigner];

        CertificateManager.VerifyScepResponseSignature(response, published);
    }

    [Fact]
    public void VerifyScepResponseSignature_UnrelatedCertificateInBundleNotSent_Throws()
    {
        // GetScepCA only validates the issuing CA, so a certificate from another
        // PKI that rides along in the GetCACert bundle must not be able to sign.
        using X509Certificate2 root = CreateRootCa("Bundle Rider Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Bundle Rider Issuing CA", root);
        using X509Certificate2 rogueRoot = CreateRootCa("Bundle Rider Rogue Root");
        using X509Certificate2 rogueSigner = CreateSigningCertificate("Bundle Rider", rogueRoot);
        SignedCms response = CreateSignedResponse(rogueSigner, X509IncludeOption.None);
        X509Certificate2Collection published = [root, issuingCa, rogueSigner];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.VerifyScepResponseSignature(response, published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    [Fact]
    public void VerifyScepResponseSignature_UnrelatedCertificateInBundleSent_Throws()
    {
        using X509Certificate2 root = CreateRootCa("Bundle Sender Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Bundle Sender Issuing CA", root);
        using X509Certificate2 rogueRoot = CreateRootCa("Bundle Sender Rogue Root");
        using X509Certificate2 rogueSigner = CreateSigningCertificate("Bundle Sender", rogueRoot);
        SignedCms response = CreateSignedResponse(rogueSigner, X509IncludeOption.EndCertOnly);
        X509Certificate2Collection published = [root, issuingCa, rogueRoot, rogueSigner];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.VerifyScepResponseSignature(response, published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    [Fact]
    public void VerifyScepResponseSignature_SignerIssuedByTheRootNotTheIssuingCa_Throws()
    {
        // The root may have issued many other CAs and certificates; only the
        // issuing CA this SCEP URL publishes may vouch for the response.
        using X509Certificate2 root = CreateRootCa("Sibling Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Sibling Issuing CA", root);
        using X509Certificate2 siblingSigner = CreateSigningCertificate("Sibling Signer", root);
        SignedCms response = CreateSignedResponse(siblingSigner, X509IncludeOption.EndCertOnly);
        X509Certificate2Collection published = [root, issuingCa];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.VerifyScepResponseSignature(response, published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    private static X509Certificate2 CreateEncryptionCertificate(
        string commonName,
        X509Certificate2 issuer
    )
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            $"CN={commonName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, true)
        );
        return request.Create(
            issuer,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1),
            RandomNumberGenerator.GetBytes(8)
        );
    }

    [Fact]
    public void SelectTrustedEncryptionCertificate_RaIssuedByIssuingCa_ReturnsTheRa()
    {
        using X509Certificate2 root = CreateRootCa("Encryption RA Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Encryption RA Issuing CA", root);
        using X509Certificate2 raEncryption = CreateEncryptionCertificate(
            "Encryption RA",
            issuingCa
        );
        X509Certificate2Collection published = [raEncryption, issuingCa, root];

        X509Certificate2 selected = CertificateManager.SelectTrustedEncryptionCertificate(
            published
        );

        Assert.Equal(raEncryption.Thumbprint, selected.Thumbprint);
    }

    [Fact]
    public void SelectTrustedEncryptionCertificate_OnlyTheIssuingCa_ReturnsTheIssuingCa()
    {
        using X509Certificate2 root = CreateRootCa("Encryption CA Only Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Encryption CA Only CA", root);
        X509Certificate2Collection published = [issuingCa];

        X509Certificate2 selected = CertificateManager.SelectTrustedEncryptionCertificate(
            published
        );

        Assert.Equal(issuingCa.Thumbprint, selected.Thumbprint);
    }

    [Fact]
    public void SelectTrustedEncryptionCertificate_UnrelatedCertificateInBundle_Throws()
    {
        // The request carries the challenge password, so it must not be
        // encrypted to a certificate from another PKI riding along in the bundle.
        using X509Certificate2 root = CreateRootCa("Encryption Rider Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Encryption Rider CA", root);
        using X509Certificate2 rogueRoot = CreateRootCa("Encryption Rider Rogue Root");
        using X509Certificate2 rogueEncryption = CreateEncryptionCertificate(
            "Encryption Rider",
            rogueRoot
        );
        X509Certificate2Collection published = [rogueEncryption, issuingCa, root];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.SelectTrustedEncryptionCertificate(published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    private static X509Certificate2 CreateCaWithKey(
        string commonName,
        X509Certificate2 issuer,
        RSA key
    )
    {
        CertificateRequest request = new(
            $"CN={commonName}",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false)
        );
        X509Certificate2 issued = request.Create(
            issuer,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(5),
            RandomNumberGenerator.GetBytes(8)
        );
        return issued.CopyWithPrivateKey(key);
    }

    [Fact]
    public void VerifyScepResponseSignature_SignerWithIssuingCaNameButAnotherKey_Throws()
    {
        // Matching the issuing CA's name is not enough: the signer must hold its key.
        using X509Certificate2 root = CreateRootCa("Same Name Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Same Name Issuing CA", root);
        using X509Certificate2 rogueRoot = CreateRootCa("Same Name Rogue Root");
        using X509Certificate2 sameNameImpostor = CreateSubordinateCa(
            "Same Name Issuing CA",
            rogueRoot
        );
        SignedCms response = CreateSignedResponse(sameNameImpostor, X509IncludeOption.EndCertOnly);
        X509Certificate2Collection published = [root, issuingCa];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.VerifyScepResponseSignature(response, published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    [Fact]
    public void VerifyScepResponseSignature_SignedByIssuingCaRenewedWithSameKey_Succeeds()
    {
        // A CA renewed with its key is the same CA, even though the response
        // carries a different certificate for it than GetCACert published.
        using X509Certificate2 root = CreateRootCa("Renewed Root");
        using RSA issuingCaKey = RSA.Create(2048);
        using X509Certificate2 issuingCa = CreateCaWithKey(
            "Renewed Issuing CA",
            root,
            issuingCaKey
        );
        using X509Certificate2 renewedIssuingCa = CreateCaWithKey(
            "Renewed Issuing CA",
            root,
            issuingCaKey
        );
        SignedCms response = CreateSignedResponse(renewedIssuingCa, X509IncludeOption.EndCertOnly);
        X509Certificate2Collection published = [root, issuingCa];

        CertificateManager.VerifyScepResponseSignature(response, published);
    }

    [Fact]
    public void SelectTrustedEncryptionCertificate_RaWithIssuingCaNameButAnotherKey_Throws()
    {
        using X509Certificate2 root = CreateRootCa("Encryption Same Name Root");
        using X509Certificate2 issuingCa = CreateSubordinateCa("Encryption Same Name CA", root);
        using X509Certificate2 rogueRoot = CreateRootCa("Encryption Same Name Rogue Root");
        using X509Certificate2 sameNameEncryption = CreateEncryptionCertificate(
            "Encryption Same Name CA",
            rogueRoot
        );
        X509Certificate2Collection published = [sameNameEncryption, issuingCa, root];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.SelectTrustedEncryptionCertificate(published)
        );
        Assert.Contains("does not chain to", ex.Message);
    }

    [Fact]
    public void VerifyScepResponseSignature_UnsignedResponse_Throws()
    {
        using X509Certificate2 root = CreateRootCa("Unsigned Root");
        SignedCms response = new(new ContentInfo([0x01, 0x02]));
        X509Certificate2Collection published = [root];

        Exception ex = Assert.ThrowsAny<Exception>(() =>
            CertificateManager.VerifyScepResponseSignature(response, published)
        );
        Assert.Contains("not signed", ex.Message);
    }
}
