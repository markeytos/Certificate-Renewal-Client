using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DotNetCertAuthSample.Services;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Turning the BouncyCastle key behind a request into a .NET key. On Linux and macOS this is
/// how the issued certificate gets its private key, after EZCA has already issued it, so a key
/// the conversion refuses costs a certificate. On Windows it backs the throwaway SCEP signer,
/// which must not leave a key container behind.
/// </summary>
public class RsaKeyConversionTests
{
    private static readonly SecureRandom Random = new();

    private static RsaPrivateCrtKeyParameters GenerateKey(int bits)
    {
        RsaKeyPairGenerator generator = new();
        generator.Init(new KeyGenerationParameters(Random, bits));
        return (RsaPrivateCrtKeyParameters)generator.GenerateKeyPair().Private;
    }

    /// <summary>
    /// A key with a field whose top byte is zero, which BouncyCastle stores one byte short. About
    /// one key in twenty has one, so a few hundred small keys always turn one up.
    /// </summary>
    private static RsaPrivateCrtKeyParameters GenerateKeyWithAShortField()
    {
        for (int attempt = 0; attempt < 2000; attempt++)
        {
            RsaPrivateCrtKeyParameters key = GenerateKey(1024);
            int modulusLength = key.Modulus.ToByteArrayUnsigned().Length;
            int half = (modulusLength + 1) / 2;
            if (
                key.Exponent.ToByteArrayUnsigned().Length < modulusLength
                || key.DP.ToByteArrayUnsigned().Length < half
                || key.DQ.ToByteArrayUnsigned().Length < half
                || key.QInv.ToByteArrayUnsigned().Length < half
            )
            {
                return key;
            }
        }
        throw new InvalidOperationException("No key with a short field turned up.");
    }

    private static void AssertSameKey(RsaPrivateCrtKeyParameters expected, RSA actual)
    {
        byte[] data = Encoding.UTF8.GetBytes("renewal");
        byte[] signature = actual.SignData(
            data,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        ISigner verifier = SignerUtilities.GetSigner("SHA256WITHRSA");
        verifier.Init(
            false,
            new RsaKeyParameters(false, expected.Modulus, expected.PublicExponent)
        );
        verifier.BlockUpdate(data, 0, data.Length);
        Assert.True(verifier.VerifySignature(signature));
    }

    [Fact]
    public void A_Key_With_A_Short_Field_Converts_On_The_Linux_And_MacOS_Path()
    {
        RsaPrivateCrtKeyParameters key = GenerateKeyWithAShortField();

        using RSA converted = new UnifiedCertStoreService(new NoStore()).ConvertToDotnetRSA(key);

        AssertSameKey(key, converted);
    }

    [Fact]
    public void Many_Keys_Convert_And_Keep_Their_Value()
    {
        for (int i = 0; i < 40; i++)
        {
            RsaPrivateCrtKeyParameters key = GenerateKey(1024);
            using RSA converted = CertUtils.ToDotnetRsa(key);
            AssertSameKey(key, converted);
        }
    }

    [Fact]
    public void A_2048_Bit_Key_Converts()
    {
        RsaPrivateCrtKeyParameters key = GenerateKey(2048);
        using RSA converted = CertUtils.ToDotnetRsa(key);
        Assert.Equal(2048, converted.KeySize);
        AssertSameKey(key, converted);
    }

#if WINDOWS
    /// <summary>
    /// The SCEP signer key used to come from BouncyCastle's DotNetUtilities.ToRSA, which creates a
    /// persisted CryptoAPI container that nothing deletes: one per SCEP run.
    /// </summary>
    [Fact]
    public void The_Windows_Scep_Signer_Key_Is_Not_Persisted()
    {
        RsaPrivateCrtKeyParameters key = GenerateKeyWithAShortField();

        using RSA converted = new WindowsCertService(new UnifiedStoreService()).ConvertToDotnetRSA(
            key
        );

        Assert.IsNotType<RSACryptoServiceProvider>(converted);
        AssertSameKey(key, converted);
    }

    /// <summary>
    /// The SCEP response is encrypted to the throwaway signer certificate, so its in-memory key
    /// has to be able to open an envelope the way the SCEP flow does.
    /// </summary>
    [Fact]
    public void A_Certificate_With_The_In_Memory_Key_Decrypts_A_Scep_Style_Envelope()
    {
        RsaPrivateCrtKeyParameters key = GenerateKey(2048);
        using RSA converted = new WindowsCertService(new UnifiedStoreService()).ConvertToDotnetRSA(
            key
        );
        CertificateRequest request = new(
            "CN=TempCert",
            converted,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using X509Certificate2 signer = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        Assert.True(signer.HasPrivateKey);
        using (RSA? signerKey = signer.GetRSAPrivateKey())
        {
            RSACng cng = Assert.IsType<RSACng>(signerKey);
            Assert.True(cng.Key.IsEphemeral);
        }
        byte[] content = Encoding.UTF8.GetBytes("issued certificate");
        EnvelopedCms envelope = new(new ContentInfo(content));
        using X509Certificate2 publicOnly = X509CertificateLoader.LoadCertificate(signer.RawData);
        envelope.Encrypt(new CmsRecipient(publicOnly));
        EnvelopedCms received = new();
        received.Decode(envelope.Encode());

        received.Decrypt(new X509Certificate2Collection(signer));

        Assert.Equal(content, received.ContentInfo.Content);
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
