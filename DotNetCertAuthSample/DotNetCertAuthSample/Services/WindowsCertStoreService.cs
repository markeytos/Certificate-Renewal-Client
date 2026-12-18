#if WINDOWS
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CERTENROLLLib;
using DotNetCertAuthSample.Models;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using X509KeyUsageFlags = System.Security.Cryptography.X509Certificates.X509KeyUsageFlags;
using X509Extension = System.Security.Cryptography.X509Certificates.X509Extension;
using EZCAClient.Services;

namespace DotNetCertAuthSample.Services;

public class WindowsCertService(IStoreService storeService) : ICertStoreService
{
    private CX509CertificateRequestPkcs10? _certRequest;
    private CX509Enrollment? _objEnroll;
    private bool _responseInstalled;

    public string CreateCSR(
        string subjectName,
        List<string> sans,
        int keylength,
        bool localStore,
        List<string> ekus,
        string KeyProvider = KeyProviders.LegacyCsp,
        X509KeyUsageFlags? keyUsageFlags = null,
        bool makePrivateKeyExportable = false,
        HashAlgorithmName? hashAlgorithm = null,
        string? challengePassword = null
    )
    {
        CX509CertificateRequestPkcs10 certRequest = new();
        certRequest.Initialize(
            localStore
                ? X509CertificateEnrollmentContext.ContextMachine
                : X509CertificateEnrollmentContext.ContextUser
        );
        if (makePrivateKeyExportable)
        {
            certRequest.PrivateKey.ExportPolicy =
                X509PrivateKeyExportFlags.XCN_NCRYPT_ALLOW_EXPORT_FLAG
                | X509PrivateKeyExportFlags.XCN_NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
        }
        else
        {
            certRequest.PrivateKey.ExportPolicy =
                X509PrivateKeyExportFlags.XCN_NCRYPT_ALLOW_EXPORT_NONE;
        }
        certRequest.PrivateKey.Length = keylength;
        certRequest.PrivateKey.KeyUsage = X509PrivateKeyUsageFlags.XCN_NCRYPT_ALLOW_ALL_USAGES;
        certRequest.PrivateKey.MachineContext = localStore;
        ApplyKeyProvider(certRequest.PrivateKey, KeyProvider);
        certRequest.PrivateKey.Create();
        // Tracked from here rather than after Encode(): the key container exists now, so a failure
        // anywhere in the rest of this method would otherwise orphan it beyond reach of
        // DiscardPendingRequest.
        _certRequest = certRequest;
        _responseInstalled = false;
        CObjectId hashAlgorithmId = new();
        hashAlgorithmId.InitializeFromAlgorithmName(
            ObjectIdGroupId.XCN_CRYPT_HASH_ALG_OID_GROUP_ID,
            ObjectIdPublicKeyFlags.XCN_CRYPT_OID_INFO_PUBKEY_ANY,
            AlgorithmFlags.AlgorithmFlagsNone,
            (hashAlgorithm ?? HashAlgorithmName.SHA256).Name ?? "SHA256"
        );
        certRequest.HashAlgorithm = hashAlgorithmId;
        CX500DistinguishedName objDN = new();
        if (sans.Count > 0)
        {
            certRequest.X509Extensions.Add((CX509Extension)CreateSans(sans));
        }
        objDN.Encode(subjectName, X500NameFlags.XCN_CERT_NAME_STR_NONE);
        certRequest.Subject = objDN;
        // Key Usage Extension
        CX509ExtensionKeyUsage extensionKeyUsage = new CX509ExtensionKeyUsage();
        // Use provided key usage flags or default to DigitalSignature and KeyEncipherment
        CERTENROLLLib.X509KeyUsageFlags usageFlags = ConvertKeyUsageFlags(keyUsageFlags);
        extensionKeyUsage.InitializeEncode(usageFlags);

        certRequest.X509Extensions.Add((CX509Extension)extensionKeyUsage);

        // Enhanced Key Usage Extension
        CObjectIds objectIds = new();
        if (ekus.Any())
        {
            CX509ExtensionEnhancedKeyUsage x509ExtensionEnhancedKeyUsage = new();
            foreach (string eku in ekus)
            {
                CObjectId ekuObjectId = new();
                ekuObjectId.InitializeFromValue(eku);
                objectIds.Add(ekuObjectId);
            }
            x509ExtensionEnhancedKeyUsage.InitializeEncode(objectIds);
            certRequest.X509Extensions.Add((CX509Extension)x509ExtensionEnhancedKeyUsage);
        }

        if (!string.IsNullOrWhiteSpace(challengePassword))
        {
            // SCEP carries its shared secret as a signed attribute of the request itself, so the
            // key that signs the request is the one the challenge is bound to. CertEnroll only
            // exposes the attribute on the V3 interface of the request.
            ((IX509CertificateRequestPkcs10V3)certRequest).ChallengePassword = challengePassword;
        }

        certRequest.Encode();
        return certRequest.RawData[EncodingType.XCN_CRYPT_STRING_BASE64REQUESTHEADER];
    }

    /// <summary>
    /// The key spec of the key the pending request was built with, so tests can check what
    /// CertEnroll actually created: 0 for none (CNG), 1 for AT_KEYEXCHANGE, 2 for AT_SIGNATURE.
    /// The raw value, since the CertEnroll interop types are embedded here and other assemblies
    /// cannot name them.
    /// </summary>
    internal int? PendingKeySpec => (int?)_certRequest?.PrivateKey.KeySpec;

    /// <summary>The provider holding the pending request's key, for tests.</summary>
    internal string? PendingProviderName => _certRequest?.PrivateKey.ProviderName;

    /// <summary>
    /// Points the key at <paramref name="keyProvider"/> with the provider type and key spec that
    /// provider needs. A legacy CryptoAPI CSP gets an AT_KEYEXCHANGE key: left alone CertEnroll
    /// creates an AT_SIGNATURE key, which Schannel refuses as a server credential, so LDAPS, RDP
    /// and IIS cannot use the certificate. A CNG key storage provider has no key spec and takes
    /// XCN_AT_NONE. The provider type has to be set before the name, or CertEnroll rejects a
    /// provider whose type differs from its default, such as the RSA SChannel CSP.
    ///
    /// No provider name means the software KSP, which is where CertEnroll creates the key when
    /// it is given no name. renewAll names none, so its renewed keys stay CNG keys, as they
    /// always were.
    /// </summary>
    internal static void ApplyKeyProvider(IX509PrivateKey privateKey, string? keyProvider)
    {
        string providerName = string.IsNullOrWhiteSpace(keyProvider)
            ? KeyProviders.SoftwareKeyStorage
            : keyProvider.Trim();
        // Only the named provider is looked up. Enumerating every installed one, as
        // CCspInformations.AddAvailableCsps does, takes seconds because the smart card CSP probes
        // for readers, and would tie every request to every third party provider loading cleanly.
        CCspInformation provider = new();
        try
        {
            provider.InitializeFromName(providerName);
        }
        catch (System.Runtime.InteropServices.COMException ex)
        {
            // NTE_BAD_PROVIDER is what an unknown name returns. Anything else is a provider that
            // is installed but could not be opened, such as a TPM that is not ready, so the real
            // error has to reach the log rather than a misleading "not installed".
            const int NteBadProvider = unchecked((int)0x80090013);
            string reason =
                ex.HResult == NteBadProvider
                    ? "is not installed on this machine"
                    : $"could not be opened: {ex.Message}";
            throw new ArgumentException($"The key provider '{providerName}' {reason}", ex);
        }

        privateKey.ProviderType = provider.Type;
        privateKey.KeySpec = KeySpecFor(provider, providerName);
        privateKey.ProviderName = provider.Name;
    }

    /// <summary>
    /// The key spec for a key from <paramref name="provider"/>. The client only builds RSA keys,
    /// and only an RSA CSP's AT_KEYEXCHANGE key can both sign the request and serve Schannel. In a
    /// DSS or Diffie-Hellman CSP the AT_KEYEXCHANGE key is a DH key that cannot sign anything, so
    /// those are refused here, before a key container exists, rather than failing later when the
    /// key is created or the request is signed.
    /// </summary>
    private static X509KeySpec KeySpecFor(CCspInformation provider, string providerName)
    {
        if (!provider.LegacyCsp)
        {
            // CNG key storage providers have no key spec.
            return X509KeySpec.XCN_AT_NONE;
        }

        return provider.Type switch
        {
            X509ProviderType.XCN_PROV_RSA_FULL
            or X509ProviderType.XCN_PROV_RSA_AES
            or X509ProviderType.XCN_PROV_RSA_SCHANNEL => X509KeySpec.XCN_AT_KEYEXCHANGE,
            _ => throw new ArgumentException(
                $"The key provider '{providerName}' cannot create an RSA key exchange key "
                    + $"(provider type {(int)provider.Type}). Use an RSA provider such as "
                    + $"'{KeyProviders.LegacyCsp}' or '{KeyProviders.SoftwareKeyStorage}'."
            ),
        };
    }

    public List<X509Certificate2> GetCertificatesIssuedByCaSki(string caSki, bool localStore)
    {
        return CertUtils.GetCACertificates(caSki, localStore);
    }

    public void DiscardPendingRequest()
    {
        if (_certRequest == null || _responseInstalled)
        {
            // Once a response is installed the key belongs to that certificate. Deleting it here
            // would leave the machine holding a certificate whose key is gone, which no later run
            // can detect or repair.
            return;
        }

        try
        {
            // The key container is created when the request is built, not when the response is
            // installed, so an unanswered request owns one until it is deleted here.
            _certRequest.PrivateKey?.Delete();
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // A key that was never created, or was already deleted, is the state we wanted.
        }
        finally
        {
            _certRequest = null;
            _objEnroll = null;
        }
    }

    public X509Certificate2? GetCertificateByThumbprint(
        string thumbprint,
        bool localStore,
        string? password = null
    )
    {
        return CertUtils.FindCertificateByThumbprint(
            storeService,
            thumbprint,
            localStore,
            password
        );
    }

    public void InstallCertificate(X509Certificate2 cert, bool localStore, string? password = null)
    {
        if (_certRequest is null)
        {
            throw new InvalidOperationException(
                "CSR must be created before installing a certificate."
            );
        }
        string pem = CryptoStaticService.ExportToPEM(cert);
        CX509Enrollment objEnroll = new();
        objEnroll.InitializeFromRequest(_certRequest);
        objEnroll.CreateRequest(EncodingType.XCN_CRYPT_STRING_BASE64);
        objEnroll.InstallResponse(
            InstallResponseRestrictionFlags.AllowUntrustedRoot,
            pem,
            EncodingType.XCN_CRYPT_STRING_BASE64HEADER,
            null
        );
        _objEnroll = objEnroll;
        _responseInstalled = true;
    }

    public void InstallCertificateWithPrivateKey(
        X509Certificate2 certificate,
        bool localStore,
        string? password = null
    )
    {
        string tempPassword = CertUtils.GetOrGeneratePasswordForCert();
        byte[] pfx = certificate.Export(X509ContentType.Pfx, tempPassword);
        X509KeyStorageFlags flags = localStore
            ? X509KeyStorageFlags.MachineKeySet
            : X509KeyStorageFlags.UserKeySet;
        certificate = X509CertificateLoader.LoadPkcs12(pfx, tempPassword, flags);
        storeService.WriteCertificateWithPrivateKeyToStore(certificate, localStore, password);
    }

    public X509Certificate2 GetCertFromStore(
        string subjectName,
        bool localStore,
        string issuerName = "",
        string templateName = "",
        string? password = null
    )
    {
        return CertUtils.GetCertFromStore(
            storeService,
            subjectName,
            localStore,
            issuerName,
            templateName,
            password
        );
    }

    public X509Certificate2 AddPrivateKeyToCertificate(
        X509Certificate2 certificate,
        bool localStore
    )
    {
        if (_objEnroll is null)
        {
            throw new InvalidOperationException(
                "CSR must be created before adding a private key to a certificate."
            );
        }
        string password = CertUtils.GetOrGeneratePasswordForCert();
        string pfxBase64 = _objEnroll.CreatePFX(
            password,
            PFXExportOptions.PFXExportChainWithRoot,
            EncodingType.XCN_CRYPT_STRING_BASE64
        );
        byte[] pfxBytes = Convert.FromBase64String(pfxBase64);
        X509Certificate2 certWithKey = X509CertificateLoader.LoadPkcs12(
            pfxBytes,
            password,
            X509KeyStorageFlags.Exportable
        );
        return certWithKey;
    }

    public RSA ConvertToDotnetRSA(RsaPrivateCrtKeyParameters rsaParams)
    {
        return DotNetUtilities.ToRSA(rsaParams);
    }

    private static CX509ExtensionAlternativeNames CreateSans(List<string> sans)
    {
        CAlternativeNames objAlternativeNames = new();
        CX509ExtensionAlternativeNames objExtensionAlternativeNames = new();

        foreach (
            SubjectAlternativeNameEntry entry in SubjectAlternativeNameParser.ParseEntries(sans)
        )
        {
            objAlternativeNames.Add(CreateSan(entry));
        }
        objExtensionAlternativeNames.InitializeEncode(objAlternativeNames);
        return objExtensionAlternativeNames;
    }

    private static CAlternativeName CreateSan(SubjectAlternativeNameEntry entry)
    {
        CAlternativeName san = new();
        switch (entry.Type)
        {
            case SANTypes.DNSName:
                san.InitializeFromString(
                    AlternativeNameType.XCN_CERT_ALT_NAME_DNS_NAME,
                    entry.Value
                );
                return san;
            case SANTypes.Rfc822Name:
                san.InitializeFromString(
                    AlternativeNameType.XCN_CERT_ALT_NAME_RFC822_NAME,
                    entry.Value
                );
                return san;
            case SANTypes.URI:
                san.InitializeFromString(AlternativeNameType.XCN_CERT_ALT_NAME_URL, entry.Value);
                return san;
            case SANTypes.IPAddress:
                san.InitializeFromRawData(
                    AlternativeNameType.XCN_CERT_ALT_NAME_IP_ADDRESS,
                    EncodingType.XCN_CRYPT_STRING_BASE64,
                    Convert.ToBase64String(entry.IPAddressOctets ?? [])
                );
                return san;
            case SANTypes.OtherName:
                CObjectId otherNameOid = new();
                otherNameOid.InitializeFromValue(
                    entry.OtherNameOid ?? SubjectAlternativeNameParser.UpnOid
                );
                // ToBeWrapped must be false: CertEnroll adds the [0] EXPLICIT tag either way, and
                // true makes it wrap the value in an OCTET STRING as well, which produces a
                // double-wrapped otherName that Windows cannot read a UPN out of. So it is given
                // the finished DER of the value and wraps nothing.
                san.InitializeFromOtherName(
                    otherNameOid,
                    EncodingType.XCN_CRYPT_STRING_BASE64,
                    Convert.ToBase64String(new DerUtf8String(entry.Value).GetDerEncoded()),
                    false
                );
                return san;
            default:
                throw new ArgumentException(
                    $"'{entry.Type}' is not a supported Subject Alternative Name type."
                );
        }
    }

    public static CERTENROLLLib.X509KeyUsageFlags? GetKeyUsages(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension.Oid?.Value == "2.5.29.15") // Key Usage OID
            {
                if (extension is not X509KeyUsageExtension keyUsageExt)
                {
                    continue;
                }

                return ConvertKeyUsage(keyUsageExt.KeyUsages);
            }
        }
        return null;
    }

    private static CERTENROLLLib.X509KeyUsageFlags ConvertKeyUsage(X509KeyUsageFlags keyUsageFlags)
    {
        CERTENROLLLib.X509KeyUsageFlags flags = 0;

        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.DigitalSignature))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_DIGITAL_SIGNATURE_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.NonRepudiation))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_NON_REPUDIATION_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.KeyEncipherment))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_KEY_ENCIPHERMENT_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.DataEncipherment))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_DATA_ENCIPHERMENT_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.KeyAgreement))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_KEY_AGREEMENT_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.KeyCertSign))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_KEY_CERT_SIGN_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.CrlSign))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_CRL_SIGN_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.EncipherOnly))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_ENCIPHER_ONLY_KEY_USAGE;
        }
        if (keyUsageFlags.HasFlag(X509KeyUsageFlags.DecipherOnly))
        {
            flags |= CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_DECIPHER_ONLY_KEY_USAGE;
        }

        return flags;
    }

    private CERTENROLLLib.X509KeyUsageFlags ConvertKeyUsageFlags(X509KeyUsageFlags? keyUsageFlags)
    {
        if (keyUsageFlags == null)
        {
            return CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_DIGITAL_SIGNATURE_KEY_USAGE
                | CERTENROLLLib.X509KeyUsageFlags.XCN_CERT_KEY_ENCIPHERMENT_KEY_USAGE;
        }

        return ConvertKeyUsage((X509KeyUsageFlags)keyUsageFlags);
    }
}
#endif
