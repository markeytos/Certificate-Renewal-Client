using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DotNetCertAuthSample.Services;

/// <summary>
/// The Windows key storage providers the client asks for by name. Only Windows builds certificate
/// requests through CertEnroll, so on Linux and macOS the provider name is ignored and these
/// values never reach a key.
/// </summary>
public static class KeyProviders
{
    /// <summary>
    /// TPM backed keys. A key created here cannot be exported, so a certificate issued against it
    /// stays on the machine it was issued to.
    /// </summary>
    public const string PlatformCrypto = "Microsoft Platform Crypto Provider";

    /// <summary>Software CNG keys. The fallback when the machine has no usable TPM.</summary>
    public const string SoftwareKeyStorage = "Microsoft Software Key Storage Provider";

    /// <summary>
    /// The legacy CSP the client used before TPM keys. Still the default for the commands that
    /// issue server certificates, where the key often has to be exported or backed up.
    /// </summary>
    public const string LegacyCsp = "Microsoft Enhanced Cryptographic Provider v1.0";

    /// <summary>
    /// The provider a device certificate should use when the caller did not name one. Device
    /// certificates identify the machine itself, so they default to the TPM and fall back to a
    /// software key only when the TPM cannot produce one.
    /// </summary>
    public static string DefaultForDeviceCertificate()
    {
        return OperatingSystem.IsWindows() ? PlatformCrypto : string.Empty;
    }

    /// <summary>
    /// The provider to retry with after <paramref name="keyProvider"/> failed, or null when there
    /// is nothing sensible left to try. Only the TPM default falls back: a provider the caller
    /// asked for by name is honored or the command fails, since silently using a weaker key than
    /// the one that was requested is worse than stopping.
    /// </summary>
    /// <summary>
    /// The provider holding the certificate's private key, or null when it has none, cannot be
    /// opened, or the platform has no named providers. Only Windows keeps keys in providers.
    /// </summary>
    public static string? GetKeyProviderName(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!OperatingSystem.IsWindows() || !certificate.HasPrivateKey)
        {
            return null;
        }

        try
        {
            using RSA? rsa = certificate.GetRSAPrivateKey();
            switch (rsa)
            {
                case RSACng cng:
                    return NullIfBlank(cng.Key.Provider?.Provider);
                case RSACryptoServiceProvider csp:
                    return NullIfBlank(csp.CspKeyContainerInfo.ProviderName);
            }

            using ECDsa? ecdsa = certificate.GetECDsaPrivateKey();
            if (ecdsa is ECDsaCng ecdsaCng)
            {
                return NullIfBlank(ecdsaCng.Key.Provider?.Provider);
            }
        }
        catch (CryptographicException)
        {
            // A key that cannot be opened says nothing about where it lives.
        }
        return null;
    }

    /// <summary>
    /// The provider a renewal uses when the caller did not name one. A key in the TPM or the
    /// software KSP stays there; a TPM key that has to be exported to a PFX moves to the software
    /// KSP, since the TPM cannot export it. Every other key gets the command's own default
    /// (<paramref name="defaultKeyProvider"/>), the provider it has always used: a smart card or
    /// third party HSM provider may need a PIN, refuse an exportable key, or not suit an
    /// unattended renewal, so keeping such a key there is left to an explicit --KeyProvider.
    /// </summary>
    public static string ForRenewal(
        string? currentKeyProvider,
        bool makePrivateKeyExportable,
        string defaultKeyProvider
    )
    {
        if (
            string.Equals(
                currentKeyProvider,
                SoftwareKeyStorage,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            return SoftwareKeyStorage;
        }

        if (string.Equals(currentKeyProvider, PlatformCrypto, StringComparison.OrdinalIgnoreCase))
        {
            return makePrivateKeyExportable ? SoftwareKeyStorage : PlatformCrypto;
        }

        return defaultKeyProvider;
    }

    /// <summary>
    /// The provider renewAll used before it kept TPM and KSP keys in place: it named none, and
    /// CertEnroll then creates the key in the software KSP.
    /// </summary>
    public const string RenewAllDefault = SoftwareKeyStorage;

    /// <summary>The documented default of renew's --KeyProvider.</summary>
    public const string RenewDefault = LegacyCsp;

    private static string? NullIfBlank(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value;

    public static string? FallbackFor(string keyProvider, bool callerSuppliedProvider)
    {
        if (callerSuppliedProvider || !OperatingSystem.IsWindows())
        {
            return null;
        }

        return keyProvider == PlatformCrypto ? SoftwareKeyStorage : null;
    }
}
