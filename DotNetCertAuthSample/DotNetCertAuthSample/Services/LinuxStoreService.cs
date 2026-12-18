using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DotNetCertAuthSample.Services;

public class LinuxStoreService : IStoreService
{
    private readonly string _userStorePath;
    private readonly string _machineStorePath = "/etc/keytos/certs";
    private const string CertEnding = "pfx";

    public LinuxStoreService()
    {
        // DoNotVerify: without it the folder comes back empty when ~/.local/share does not exist
        // yet (common for root on a minimal server), which made the store a path relative to
        // whatever directory the command happened to run in.
        string homeDir = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify
        );
        _userStorePath = Path.Combine(homeDir, "keytos", "certs");
    }

    /// <summary>Points the store at other folders, so tests do not touch the real ones.</summary>
    internal LinuxStoreService(string userStorePath, string machineStorePath)
    {
        _userStorePath = userStorePath;
        _machineStorePath = machineStorePath;
    }

    public X509Certificate2Collection FindCertificatesBySubject(
        string subjectName,
        bool localStore,
        string? password = null
    )
    {
        string? storePath = GetExistingStorePath(localStore);

        return FindCertificates(
            storePath,
            password,
            cert => CertUtils.MatchesSubjectDistinguishedName(cert, subjectName)
        );
    }

    public X509Certificate2Collection FindCertificatesByTemplate(
        string templateName,
        bool localStore,
        string? password = null
    )
    {
        string? storePath = GetExistingStorePath(localStore);

        return FindCertificates(
            storePath,
            password,
            cert =>
                cert.Extensions.FirstOrDefault(ext =>
                    ext.Oid != null
                    && (
                        ext.Oid.Value == "1.3.6.1.4.1.311.20.2"
                        || ext.Oid.Value == "1.3.6.1.4.1.311.21.7"
                    )
                    && ext.Format(false).Contains(templateName, StringComparison.OrdinalIgnoreCase)
                ) != null
        );
    }

    public X509Certificate2Collection FindCertificatesByIssuer(
        string issuerName,
        bool localStore,
        string? password = null
    )
    {
        string? storePath = GetExistingStorePath(localStore);

        return FindCertificates(
            storePath,
            password,
            cert => CertUtils.MatchesIssuerDistinguishedName(cert, issuerName)
        );
    }

    public X509Certificate2Collection GetAllCertificatesInStore(
        bool localStore,
        string? password = null
    )
    {
        string? storePath = GetExistingStorePath(localStore);
        return FindCertificates(storePath, password, _ => true);
    }

    /// <summary>
    /// Opens every PFX in the store, with the password the caller gave or, failing that, the one
    /// this store saved next to it when it installed the certificate. Commands that never ask
    /// for a password, such as renewAll, can only see the store through those saved passwords.
    /// </summary>
    private static X509Certificate2Collection FindCertificates(
        string? storePath,
        string? password,
        Func<X509Certificate2, bool> matchFunc
    )
    {
        X509Certificate2Collection matchingCerts = [];
        if (storePath == null)
        {
            return matchingCerts;
        }
        foreach (string certFile in Directory.GetFiles(storePath, $"*.{CertEnding}"))
        {
            X509Certificate2? cert = LoadStoredCertificate(certFile, password);
            if (cert != null && matchFunc(cert))
            {
                matchingCerts.Add(cert);
            }
        }
        return matchingCerts;
    }

    private static X509Certificate2? LoadStoredCertificate(string certFile, string? password)
    {
        List<string> candidates = [];
        if (!string.IsNullOrWhiteSpace(password))
        {
            candidates.Add(password);
        }
        string savedPasswordPath = GetPasswordPathForCertificateFile(certFile);
        try
        {
            if (File.Exists(savedPasswordPath))
            {
                candidates.Add(File.ReadAllText(savedPasswordPath));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Without its saved password the file can still open with the caller's one.
        }

        foreach (string candidate in candidates.Distinct(StringComparer.Ordinal))
        {
            try
            {
                return X509CertificateLoader.LoadPkcs12FromFile(certFile, candidate);
            }
            catch (CryptographicException)
            {
                // Wrong password, or not a PFX this store wrote: try the next one.
            }
        }
        return null;
    }

    public void RemoveCertificateFromStore(X509Certificate2 certificate, bool localStore)
    {
        string storePath = GetStorePath(localStore);
        File.Delete(Path.Combine(storePath, GetFileNameFromCertificate(certificate)));
        File.Delete(Path.Combine(storePath, GetPasswordFileNameFromCertificate(certificate)));
    }

    public void WriteCertificateWithPrivateKeyToStore(
        X509Certificate2 certificate,
        bool localStore,
        string? password = null
    )
    {
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("Certificate must have a private key for installation");
        }

        string storePath = GetStorePath(localStore);
        CreateDirectoryIfNotExists(storePath);

        string certFilename = GetFileNameFromCertificate(certificate);
        string certPath = Path.Combine(storePath, certFilename);

        string passwordFileName = GetPasswordFileNameFromCertificate(certificate);
        string passwordPath = Path.Combine(storePath, passwordFileName);

        password = CertUtils.GetOrGeneratePasswordForCert(password);
        byte[] certBytes = certificate.Export(X509ContentType.Pfx, password);

        // Both files are readable by their owner only from the moment they exist: the PFX and
        // the password that opens it sit side by side. The password goes first, so a PFX in the
        // store always has its password next to it.
        OwnerOnlyFile.WriteAllText(passwordPath, password);
        OwnerOnlyFile.WriteAllBytes(certPath, certBytes);

        Console.WriteLine(
            $"Certificate installed at {certPath} with password stored at {passwordPath}"
        );
    }

    private string GetFileNameFromCertificate(X509Certificate2 certificate)
    {
        return $"{certificate.Thumbprint}.{CertEnding}";
    }

    private static string GetPasswordFileNameFromCertificate(X509Certificate2 certificate)
    {
        return $"{certificate.Thumbprint}_password.txt";
    }

    private static string GetPasswordPathForCertificateFile(string certFile)
    {
        return Path.Combine(
            Path.GetDirectoryName(certFile) ?? string.Empty,
            $"{Path.GetFileNameWithoutExtension(certFile)}_password.txt"
        );
    }

    private string GetStorePath(bool localStore)
    {
        return localStore ? _machineStorePath : _userStorePath;
    }

    /// <summary>
    /// The store folder, or null when nothing has been installed there yet: a store that does
    /// not exist holds no certificates, and a scheduled renewAll on a fresh machine has nothing
    /// to renew rather than an error to report.
    /// </summary>
    private string? GetExistingStorePath(bool localStore)
    {
        string storePath = GetStorePath(localStore);
        return Directory.Exists(storePath) ? storePath : null;
    }

    private static void CreateDirectoryIfNotExists(string path)
    {
        OwnerOnlyFile.CreateDirectory(path);
    }
}
