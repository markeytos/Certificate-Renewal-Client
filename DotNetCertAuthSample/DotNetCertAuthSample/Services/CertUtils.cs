using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1.X509;
using X509Extension = System.Security.Cryptography.X509Certificates.X509Extension;

namespace DotNetCertAuthSample.Services;

public static class CertUtils
{
    public static string GetOrGeneratePasswordForCert(string? password = null)
    {
        if (!string.IsNullOrWhiteSpace(password))
        {
            return password;
        }

        const string alphanumericCharacters =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        return RandomNumberGenerator.GetString(alphanumericCharacters, 30);
    }

    /// <summary>
    /// Smallest RSA key this client is willing to create.
    /// </summary>
    public const int MinimumRsaKeyLength = 2048;

    /// <summary>
    /// RSA key length used when the key of the certificate being renewed cannot be reused.
    /// </summary>
    public const int DefaultRsaKeyLength = 4096;

    /// <summary>
    /// Returns the RSA key length to reuse when renewing <paramref name="cert"/>, or null when its
    /// key cannot be reused because it is not RSA or is weaker than <see cref="MinimumRsaKeyLength"/>.
    /// </summary>
    public static int? GetReusableRsaKeyLength(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);

        using RSA? rsa = cert.GetRSAPublicKey();
        if (rsa == null || rsa.KeySize < MinimumRsaKeyLength)
        {
            return null;
        }

        return rsa.KeySize;
    }

    public static int GetKeyLength(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);

        // RSA
        using RSA? rsa = cert.GetRSAPublicKey();
        if (rsa != null)
        {
            return rsa.KeySize;
        }

        // ECDSA
        using ECDsa? ecdsa = cert.GetECDsaPublicKey();
        if (ecdsa != null)
            return ecdsa.KeySize;

        throw new ArgumentException("Certificate Key not supported");
    }

    public static HashAlgorithmName GetHashAlgorithm(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);

        // Anything else (SHA1, MD5, or an algorithm that does not carry the hash in its OID such
        // as RSASSA-PSS) falls back to SHA256 so we never sign a request with a weaker hash
        return cert.SignatureAlgorithm.Value switch
        {
            // sha384WithRSAEncryption, ecdsa-with-SHA384
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
            // sha512WithRSAEncryption, ecdsa-with-SHA512
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };
    }

    public static int GetPercentageOfLifetimeLeft(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);
        double totalLifetime = (cert.NotAfter - cert.NotBefore).TotalDays;
        double remainingLifetime = (cert.NotAfter - DateTime.UtcNow).TotalDays;
        if (totalLifetime <= 0)
        {
            return 0;
        }

        if (remainingLifetime <= 0)
        {
            return 0;
        }
        return (int)((remainingLifetime / totalLifetime) * 100);
    }

    public static X509Certificate2 GetCertFromStore(
        IStoreService storeService,
        string subjectName,
        bool localStore,
        string issuerName = "",
        string templateName = "",
        string? password = null
    )
    {
        X509Certificate2Collection certs = storeService.FindCertificatesBySubject(
            subjectName,
            localStore,
            password
        );
        X509Certificate2? cert = null;
        if (certs.Count > 0)
        {
            // The template and issuer narrow down the certificates that carry this subject. They
            // never stand on their own: a store usually holds many certificates from one CA or
            // template, and renewing (then binding) one issued to another subject is far worse
            // than ignoring a filter. Each store matches them its own way, so the store is asked
            // and its answer is intersected with the subject matches.
            //
            // The Windows and macOS stores also match a subject by substring, so "contoso.com"
            // finds www.contoso.com too. Where the subject matches exactly, only those
            // certificates are considered, before any filter gets to rule them out.
            List<X509Certificate2> exactMatches = certs
                .Where(i => MatchesSubjectDistinguishedName(i, subjectName))
                .ToList();
            List<X509Certificate2> subjectMatches =
                exactMatches.Count > 0 ? exactMatches : [.. certs];
            List<X509Certificate2> candidates = [.. subjectMatches];
            if (!string.IsNullOrWhiteSpace(templateName))
            {
                candidates = KeepCertificatesIn(
                    candidates,
                    storeService.FindCertificatesByTemplate(templateName, localStore, password)
                );
            }
            if (!string.IsNullOrWhiteSpace(issuerName))
            {
                candidates = KeepCertificatesIn(
                    candidates,
                    storeService.FindCertificatesByIssuer(issuerName, localStore, password)
                );
            }
            // When the filters rule out every certificate with this subject, the subject alone
            // decides, which is what happened before whenever a filter matched nothing at all.
            if (candidates.Count == 0)
            {
                candidates = subjectMatches;
            }
            cert =
                candidates
                    .OrderByDescending(x => x.NotAfter)
                    .FirstOrDefault(i => MatchesSubjectDistinguishedName(i, subjectName))
                ?? candidates.OrderByDescending(x => x.NotAfter).First();
        }
        else
        {
            List<X509Certificate2> matchingCertificates = [];
            X509Certificate2Collection allStoreCertificates =
                storeService.GetAllCertificatesInStore(localStore, password);
            foreach (
                X509Certificate2 storeCert in allStoreCertificates.OrderByDescending(i =>
                    i.NotAfter
                )
            )
            {
                if (
                    CheckCertificateTemplate(storeCert, templateName)
                    && CheckCertificateIssuer(storeCert, issuerName)
                    && storeCert.Subject.Contains(subjectName)
                )
                {
                    matchingCertificates.Add(storeCert);
                }
            }
            if (matchingCertificates.Count == 1)
            {
                cert = matchingCertificates[0];
            }
            else if (matchingCertificates.Count > 1)
            {
                cert =
                    matchingCertificates
                        .OrderByDescending(x => x.NotAfter)
                        .FirstOrDefault(i => MatchesSubjectDistinguishedName(i, subjectName))
                    ?? matchingCertificates.OrderByDescending(x => x.NotAfter).First();
            }
        }
        if (cert == null)
        {
            throw new FileNotFoundException(
                $"Could not find certificate for domain {subjectName} in {StoreString(localStore)}"
            );
        }
        return cert;
    }

    private static List<X509Certificate2> KeepCertificatesIn(
        List<X509Certificate2> candidates,
        X509Certificate2Collection allowed
    )
    {
        HashSet<string> allowedThumbprints = allowed
            .Select(certificate => certificate.Thumbprint)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return candidates
            .Where(certificate => allowedThumbprints.Contains(certificate.Thumbprint))
            .ToList();
    }

    public static X509Store GetCertStore(bool localStore)
    {
        return new X509Store(localStore ? StoreLocation.LocalMachine : StoreLocation.CurrentUser);
    }

    /// <summary>
    /// The certificates in the store that were issued by the CA with this subject key identifier.
    /// The store is the one the certificates were installed through, which on Linux is a folder of
    /// PFX files rather than a .NET X509Store. Certificates that expired long enough ago are left
    /// out and, as far as the store allows, removed.
    /// </summary>
    public static List<X509Certificate2> GetCACertificates(
        IStoreService storeService,
        string caSki,
        bool localStore
    )
    {
        if (string.IsNullOrWhiteSpace(caSki))
        {
            throw new ArgumentException("CA SKI cannot be null or empty.", nameof(caSki));
        }
        string normalizedTargetSki = NormalizeHex(caSki);

        List<X509Certificate2> certificates = storeService
            .GetAllCertificatesInStore(localStore)
            .Where(cert =>
            {
                string authorityKeyId = GetAuthorityKeyIdentifier(cert);
                return !string.IsNullOrWhiteSpace(authorityKeyId)
                    && NormalizeHex(authorityKeyId) == normalizedTargetSki;
            })
            .ToList();
        DateTime utcNow = DateTime.UtcNow;
        List<X509Certificate2> currentCertificates = new();
        foreach (X509Certificate2 certificate in certificates)
        {
            if (!IsExpiredLongEnoughToRemove(certificate.NotAfter, utcNow))
            {
                currentCertificates.Add(certificate);
                continue;
            }

            try
            {
                storeService.RemoveCertificateFromStore(certificate, localStore);
            }
            catch (Exception ex)
                when (ex is CryptographicException or UnauthorizedAccessException or IOException)
            {
                // Clean up is a courtesy: the certificate is left out of the results either way,
                // so a store that cannot be written to must not stop renewAll.
            }
        }
        return currentCertificates;
    }

    /// <summary>
    /// The .NET form of a BouncyCastle RSA private key, held in memory only. RSAParameters wants
    /// every field at its full length: D as long as the modulus, the CRT values half as long. A
    /// BouncyCastle integer drops its leading zero bytes, so about one key in twenty has a field
    /// that is a byte short, and ImportParameters refuses those. The key is never persisted, so
    /// nothing is left behind in a key container (BouncyCastle's DotNetUtilities.ToRSA creates a
    /// persisted CryptoAPI container on Windows).
    /// </summary>
    public static RSA ToDotnetRsa(Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] modulus = key.Modulus.ToByteArrayUnsigned();
        int halfLength = (modulus.Length + 1) / 2;
        RSAParameters parameters = new()
        {
            Modulus = modulus,
            Exponent = key.PublicExponent.ToByteArrayUnsigned(),
            D = ToFixedLength(key.Exponent, modulus.Length),
            P = ToFixedLength(key.P, halfLength),
            Q = ToFixedLength(key.Q, halfLength),
            DP = ToFixedLength(key.DP, halfLength),
            DQ = ToFixedLength(key.DQ, halfLength),
            InverseQ = ToFixedLength(key.QInv, halfLength),
        };

        RSA rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(parameters);
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
            CryptographicOperations.ZeroMemory(parameters.P);
            CryptographicOperations.ZeroMemory(parameters.Q);
            CryptographicOperations.ZeroMemory(parameters.DP);
            CryptographicOperations.ZeroMemory(parameters.DQ);
            CryptographicOperations.ZeroMemory(parameters.InverseQ);
        }
        return rsa;
    }

    private static byte[] ToFixedLength(Org.BouncyCastle.Math.BigInteger value, int length)
    {
        byte[] bytes = value.ToByteArrayUnsigned();
        if (bytes.Length == length)
        {
            return bytes;
        }
        if (bytes.Length > length)
        {
            throw new CryptographicException(
                $"An RSA key field is {bytes.Length} bytes, longer than the {length} its key size allows."
            );
        }
        byte[] padded = new byte[length];
        bytes.CopyTo(padded, length - bytes.Length);
        CryptographicOperations.ZeroMemory(bytes);
        return padded;
    }

    /// <summary>
    /// Certificates stay in the store for a month after they expire, so renewAll's rotation
    /// records must outlive that month (see SettingsService.ShouldKeepRotationRecord).
    /// </summary>
    public static bool IsExpiredLongEnoughToRemove(DateTime notAfter, DateTime utcNow)
    {
        return notAfter < utcNow.AddMonths(-1);
    }

    public static string GetAuthorityKeyIdentifier(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);
        try
        {
            X509Extension? extension = cert.Extensions["2.5.29.35"];
            if (extension is null || extension.RawData.Length == 0)
            {
                return string.Empty;
            }

            AsnReader reader = new(extension.RawData, AsnEncodingRules.DER);
            AsnReader sequence = reader.ReadSequence();
            Asn1Tag tag = sequence.PeekTag();

            // AuthorityKeyIdentifier ::= SEQUENCE {
            //   keyIdentifier             [0] KeyIdentifier           OPTIONAL,
            //   authorityCertIssuer       [1] GeneralNames            OPTIONAL,
            //   authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL
            // }
            //
            // We want [0], which is the keyIdentifier.
            if (tag is { TagClass: TagClass.ContextSpecific, TagValue: 0 })
            {
                byte[] keyIdentifier = sequence.ReadOctetString(
                    new Asn1Tag(TagClass.ContextSpecific, 0)
                );
                return Convert.ToHexString(keyIdentifier).ToLowerInvariant();
            }
        }
        catch { }

        return string.Empty;
    }

    public static string NormalizeHex(string value) =>
        value
            .Replace(":", "", StringComparison.Ordinal)
            .Replace(" ", "", StringComparison.Ordinal)
            .Trim()
            .ToUpperInvariant();

    /// <summary>
    /// The certificate with this thumbprint, or null when the store does not hold it.
    /// </summary>
    public static X509Certificate2? FindCertificateByThumbprint(
        IStoreService storeService,
        string thumbprint,
        bool localStore,
        string? password = null
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(thumbprint);
        return storeService
            .GetAllCertificatesInStore(localStore, password)
            .FirstOrDefault(storeCertificate =>
                storeCertificate.Thumbprint.Equals(
                    thumbprint,
                    StringComparison.OrdinalIgnoreCase
                )
            );
    }

    /// <summary>
    /// Turns a bare name into a distinguished name. Both certificate request builders hand the
    /// subject to a DN parser that rejects a value with no attribute, and the name of a machine
    /// without an Active Directory computer object is a bare FQDN.
    /// </summary>
    public static string EnsureDistinguishedName(string subjectName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subjectName);
        subjectName = subjectName.Trim();
        try
        {
            // Any parsable distinguished name is left alone, not just one that happens to lead
            // with CN: prefixing "OU=Devices,DC=contoso,DC=com" would make a nonsense common name
            // out of the whole thing.
            _ = new X509Name(subjectName);
            return subjectName;
        }
        catch (Exception)
        {
            return "CN=" + subjectName;
        }
    }

    /// <summary>
    /// Parses a subject the way Windows CertEnroll does. A distinguished name string lists its
    /// most specific part first ("CN=host, O=Contoso, C=US", which is also how .NET prints a
    /// certificate's subject), while the encoded name starts from the least specific one, so the
    /// string is read in reverse. Read in order, a renewal request would flip the subject of the
    /// certificate it renews, and the same --SubjectName would encode differently on Windows.
    /// </summary>
    public static X509Name ParseSubjectName(string subjectName)
    {
        return new X509Name(true, subjectName);
    }

    public static string StoreString(bool localStore)
    {
        if (localStore)
        {
            return "local store";
        }
        return "user store";
    }

    public static bool CheckCertificateTemplate(X509Certificate2 cert, string templateName)
    {
        if (string.IsNullOrWhiteSpace(templateName))
        {
            return true;
        }
        string? certTemplateName = GetCertificateTemplateName(cert);
        return templateName.Equals(certTemplateName?.Trim());
    }

    public static bool CheckCertificateIssuer(X509Certificate2 cert, string issuerName)
    {
        if (string.IsNullOrWhiteSpace(issuerName))
        {
            return true;
        }
        return cert.Issuer.Contains(issuerName);
    }

    private static string? GetCertificateTemplateName(X509Certificate2 certificate)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (extension.Oid?.Value == "1.3.6.1.4.1.311.20.2")
            {
                AsnEncodedData asnData = new(extension.Oid, extension.RawData);
                return asnData.Format(true);
            }
        }
        return null;
    }

    public static bool MatchesSubjectDistinguishedName(X509Certificate2 cert, string subjectName)
    {
        try
        {
            X509Name certSubjectDN = new(cert.Subject);
            X509Name inputSubjectDN = new(subjectName);
            if (!certSubjectDN.Equivalent(inputSubjectDN))
            {
                throw new Exception();
            }
            return true;
        }
        catch
        {
            string commonName = cert.GetNameInfo(X509NameType.SimpleName, false);
            return string.Equals(
                commonName,
                subjectName.Replace("CN=", "").Trim(),
                StringComparison.OrdinalIgnoreCase
            );
        }
    }

    public static bool MatchesIssuerDistinguishedName(X509Certificate2 cert, string issuerName)
    {
        try
        {
            X509Name certIssuerDN = new(cert.Issuer);
            X509Name inputIssuerDN = new(issuerName);
            if (!certIssuerDN.Equivalent(inputIssuerDN))
            {
                throw new Exception();
            }
            return true;
        }
        catch
        {
            string commonName = cert.GetNameInfo(X509NameType.SimpleName, true);
            return string.Equals(
                commonName,
                issuerName.Replace("CN=", "").Trim(),
                StringComparison.OrdinalIgnoreCase
            );
        }
    }
}
