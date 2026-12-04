using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Azure.Core;
using Azure.Identity;
using CommandLine;
using DotNetCertAuthSample.Models;
using DotNetCertAuthSample.Services;
using EZCAClient.Managers;
using EZCAClient.Models;
using EZCAClient.Services;
using Microsoft.ApplicationInsights;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using ContentInfo = System.Security.Cryptography.Pkcs.ContentInfo;
using SignerInfo = System.Security.Cryptography.Pkcs.SignerInfo;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;
using X509Extension = System.Security.Cryptography.X509Certificates.X509Extension;

namespace DotNetCertAuthSample.Managers;

public class CertificateManager(
    ICertStoreService certStoreService,
    ISystemInfoService systemInfoService,
    ISettingsService settingsService
)
{
    private ILogger? _logger;
    private RenewArgModel? _renewArgModel;
    private RenewAllArgModel? _renewAllArgModel;
    private GenerateArgModel? _generateArgModel;
    private RegisterArgModel? _registerArgModel;
    private CreateDCCertificate? _createDCCertArgModel;
    private SCEPArgModel? _scepArgModel;
    private readonly HttpClient _httpClient = new();
    private TelemetryClient? _telemetryClient;

    public int InitializeManager(RenewArgModel values)
    {
        _logger = CreateLogger(values.AppInsightsKey);
        _renewArgModel = values;
        return 0;
    }

    public int InitializeManager(RenewAllArgModel values)
    {
        _logger = CreateLogger(values.AppInsightsKey);
        _renewAllArgModel = values;
        return 0;
    }

    public int InitializeManager(GenerateArgModel values)
    {
        _logger = CreateLogger(values.AppInsightsKey);
        _generateArgModel = values;
        return 0;
    }

    public int InitializeManager(RegisterArgModel values)
    {
        _logger = CreateLogger(values.AppInsightsKey);
        _registerArgModel = values;
        return 0;
    }

    public int InitializeManager(CreateDCCertificate values)
    {
        _logger = CreateLogger(values.AppInsightsKey);
        if (!string.IsNullOrWhiteSpace(values.EKUsInputs))
        {
            values.EKUs = values.EKUsInputs.Split(',').ToList();
        }

        _createDCCertArgModel = values;
        return 0;
    }

    public int InitializeManager(SCEPArgModel values)
    {
        _logger = CreateLogger(values.AppInsightsKey);
        if (!string.IsNullOrWhiteSpace(values.EKUsInputs))
        {
            values.EKUs = values.EKUsInputs.Split(',').ToList();
        }

        _scepArgModel = values;
        return 0;
    }

    public int ProcessError(IEnumerable<Error> errs)
    {
        return 1;
    }

    public async Task<int> CallCertActionAsync()
    {
        int response = -1;
        if (_renewArgModel != null)
        {
            response = await RenewAsync(_renewArgModel);
        }
        else if (_generateArgModel != null)
        {
            response = await CreateCertAsync(_generateArgModel);
        }
        else if (_registerArgModel != null)
        {
            response = await RegisterDomainAsync(_registerArgModel);
        }
        else if (_createDCCertArgModel != null)
        {
            response = await CreateDCCertAsync(_createDCCertArgModel);
        }
        else if (_scepArgModel != null)
        {
            response = await CreateSCEPCertificate(_scepArgModel);
        }
        else if (_renewAllArgModel != null)
        {
            response = await RenewAllCertificatesAsync(_renewAllArgModel);
        }

        if (_telemetryClient != null)
        {
            await _telemetryClient.FlushAsync(CancellationToken.None);
            Thread.Sleep(5000);
        }

        return response;
    }

    private async Task<int> RenewAllCertificatesAsync(RenewAllArgModel values)
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }
        ArgumentException.ThrowIfNullOrWhiteSpace(values.authoritySubjectKeys);
        if (values.RenewalPercentage <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(values.RenewalPercentage));
        }
        int result = 0;
        try
        {
            LogInformation($"Renewing certificate for {values.authoritySubjectKeys}");
            LogInformation(
                $"Getting certificate from {CertUtils.StoreString(values.LocalCertStore)}"
            );
            List<X509Certificate2> certs = new();
            foreach (string ski in values.authoritySubjectKeys.Split(','))
            {
                certs.AddRange(
                    certStoreService.GetCertificatesIssuedByCaSki(ski, values.LocalCertStore)
                );
            }
            if (certs.Count == 0)
            {
                LogInformation($"No certificate found for {values.authoritySubjectKeys}");
                return 0;
            }
            LogInformation($"Retrieved  {certs.Count} certificates");
            SettingsModel settings = settingsService.GetSettings(_logger);
            foreach (X509Certificate2 cert in certs)
            {
                LogInformation(
                    $"Analyzing certificate for {cert.Subject} with thumbprint  {cert.Thumbprint}"
                );
                if (CertUtils.GetPercentageOfLifetimeLeft(cert) <= values.RenewalPercentage)
                {
                    if (
                        settings.RotatedCertificates.Any(x =>
                            x.Thumbprint.Equals(
                                cert.Thumbprint,
                                StringComparison.InvariantCultureIgnoreCase
                            )
                        )
                    )
                    {
                        LogInformation(
                            "Skipping certificate with thumbprint "
                                + cert.Thumbprint
                                + " since it has already been rotated"
                        );
                    }
                    else if (cert.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
                    {
                        LogError(
                            new(
                                $"Certificate for {cert.Subject} with thumbprint {cert.Thumbprint} expired on {cert.NotAfter} and can't be renewed. If no newer certificate has replaced it, create a new one."
                            )
                        );
                        result += 1;
                    }
                    else
                    {
                        result += await RenewCertificatesAsync(cert, values, settings);
                    }
                }
                else
                {
                    LogInformation(
                        $"Skipping certificate for {cert.Subject} with thumbprint  {cert.Thumbprint} since its lifetime is longer than  {values.RenewalPercentage}%"
                    );
                }
            }
        }
        catch (Exception ex)
        {
            LogError(ex, $"Error renewing certificates for {values.authoritySubjectKeys}");
            return 1;
        }
        return result;
    }

    private async Task<int> RenewCertificatesAsync(
        X509Certificate2 cert,
        RenewAllArgModel values,
        SettingsModel settings
    )
    {
        try
        {
            LogInformation(
                $"Found certificate with thumbprint {cert.Thumbprint} and subject {cert.Subject} expiring on {cert.NotAfter}"
            );
            string csr = CreateRenewalCSR(
                cert,
                values.LocalCertStore,
                string.Empty,
                makePrivateKeyExportable: false
            );
            LogInformation("Renewing certificate");
            EZCAClientClass ezcaClient = new(_httpClient, _logger, values.url);
            string createdCert = await ezcaClient.RenewCertificateAsync(cert, csr);
            X509Certificate2 certReturned = CryptoStaticService.ImportCertFromPEMString(
                createdCert
            );
            certStoreService.InstallCertificate(certReturned, values.LocalCertStore);
            LogInformation(
                $"Certificate {cert.SubjectName} with thumbprint {cert.Thumbprint} was renewed successfully"
            );
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                APIResultModel rdpResult = systemInfoService.CheckIfRDPCertAndRenew(
                    cert.Thumbprint,
                    certReturned.Thumbprint
                );
                if (rdpResult.Success && !string.IsNullOrWhiteSpace(rdpResult.Message))
                {
                    LogInformation(rdpResult.Message);
                }
                else if (!rdpResult.Success)
                {
                    LogError(new(rdpResult.Message));
                }

                APIResultModel iisResult = systemInfoService.CheckIfIISCertAndRenew(
                    cert.Thumbprint,
                    certReturned.Thumbprint
                );
                if (iisResult.Success && !string.IsNullOrWhiteSpace(iisResult.Message))
                {
                    LogInformation(iisResult.Message);
                }
                else if (!iisResult.Success)
                {
                    LogError(new(iisResult.Message));
                }
            }
            settings.RotatedCertificates.Add(new(cert.Thumbprint, cert.NotAfter));
            settingsService.SaveSettings(settings, _logger);
        }
        catch (Exception ex)
        {
            LogError(
                ex,
                $"Error renewing certificate {cert.SubjectName} with thumbprint {cert.Thumbprint} {ex.Message}"
            );
            return 1;
        }

        return 0;
    }

    private async Task<int> RenewAsync(RenewArgModel values)
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }

        try
        {
            AssertCorrectRenewArgModel(values);

            X509Certificate2? cert;
            if (!string.IsNullOrWhiteSpace(values.SourceFile))
            {
                LogInformation($"Loading certificate from file {values.SourceFile}");
                cert = LoadCertFromFile(values.SourceFile, values.Password);
                if (cert == null)
                {
                    return 1;
                }
            }
            else
            {
                LogInformation(
                    $"Getting certificate from {CertUtils.StoreString(values.LocalCertStore)}"
                );
                cert = certStoreService.GetCertFromStore(
                    values.Domain!.Trim(),
                    values.LocalCertStore,
                    values.issuer,
                    values.template,
                    values.Password
                );
            }

            LogInformation(
                $"Renewing certificate for {(string.IsNullOrWhiteSpace(values.Domain) ? cert.Subject : values.Domain)}"
            );
            LogInformation(
                $"Found certificate with thumbprint {cert.Thumbprint} and subject {cert.Subject} expiring on {cert.NotAfter}"
            );

            string csr = CreateRenewalCSR(
                cert,
                values.LocalCertStore,
                values.KeyProvider,
                ShouldMakePrivateKeyExportable(values.Path),
                values.KeyLength
            );
            LogInformation($"Renewing certificate");
            EZCAClientClass ezcaClient = new(_httpClient, _logger, values.url);
            string createdCert = await ezcaClient.RenewCertificateAsync(cert, csr);
            X509Certificate2 certReturned = CryptoStaticService.ImportCertFromPEMString(
                createdCert
            );
            certStoreService.InstallCertificate(
                certReturned,
                values.LocalCertStore,
                values.Password
            );
            LogInformation($"Certificate {cert.Subject} was renewed successfully");
            if (values.RDPCert)
            {
                LogInformation($"Setting RDP certificate");
                SetRDPCertificate(
                    CryptoStaticService.ImportCertFromPEMString(createdCert).Thumbprint
                );
            }

            await CheckAndSaveCertificateToPathAsync(
                certReturned,
                values.LocalCertStore,
                values.Path,
                values.Password
            );

            if (!string.IsNullOrWhiteSpace(values.IISSite))
            {
                LogInformation($"Setting IIS certificate");
                SetIISCertificate(certReturned, values.IISSite);
            }
        }
        catch (Exception ex)
        {
            LogError(ex, $"Error renewing certificate for {values.Domain}");
            return 1;
        }

        return 0;
    }

    private string CreateRenewalCSR(
        X509Certificate2 cert,
        bool localStore,
        string keyProvider,
        bool makePrivateKeyExportable,
        int? keyLengthOverride = null
    )
    {
        X509KeyUsageFlags? keyUsages = null;
        foreach (X509Extension ext in cert.Extensions)
        {
            if (ext is X509KeyUsageExtension keyUsage)
            {
                keyUsages = keyUsage.KeyUsages;
                break;
            }
        }

        int keyLength = keyLengthOverride ?? GetReusableKeyLength(cert);
        HashAlgorithmName hashAlgorithm = CertUtils.GetHashAlgorithm(cert);
        LogInformation(
            $"Creating CSR for certificate with a {keyLength} bit key and {hashAlgorithm.Name}"
        );
        return certStoreService.CreateCSR(
            cert.SubjectName.Name,
            GetSubjectAlternativeNames(cert)
                .Where(i => i.Type == SANTypes.DNSName)
                .Select(i => i.Value)
                .ToList(),
            keyLength,
            localStore,
            [],
            keyProvider,
            keyUsages,
            makePrivateKeyExportable,
            hashAlgorithm
        );
    }

    /// <summary>
    /// Key length to request when renewing <paramref name="cert"/> without an explicit --KeyLength.
    /// Only an RSA key of at least <see cref="CertUtils.MinimumRsaKeyLength"/> bits can be reused:
    /// CSRs are always created with an RSA key, so reusing the size of an EC key (256, 384, 521)
    /// would ask for an unusably weak RSA key, and reusing a legacy RSA size would downgrade the
    /// certificate.
    /// </summary>
    private int GetReusableKeyLength(X509Certificate2 cert)
    {
        int? reusableKeyLength = CertUtils.GetReusableRsaKeyLength(cert);
        if (reusableKeyLength.HasValue)
        {
            return reusableKeyLength.Value;
        }

        LogWarning(
            $"The certificate being renewed does not have an RSA key of at least {CertUtils.MinimumRsaKeyLength} bits, "
                + $"requesting a new {CertUtils.DefaultRsaKeyLength} bit RSA key instead"
        );
        return CertUtils.DefaultRsaKeyLength;
    }

    private bool ShouldMakePrivateKeyExportable(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        path = ParseAndCreateCertificatePath(path);
        return ShouldIncludePrivateKey(path);
    }

    private async Task CheckAndSaveCertificateWithPrivateKeyToPathAsync(
        X509Certificate2 createdCert,
        string? path,
        string? password
    )
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        path = ParseAndCreateCertificatePath(path);
        bool inBinaryForm = IsBinaryCertificateFormat(path);
        bool includePrivateKey = ShouldIncludePrivateKey(path);

        if (includePrivateKey && !createdCert.HasPrivateKey)
        {
            throw new ArgumentException(
                "The certificate does not have a private key to export, but the file extension indicates that the private key should be included."
            );
        }

        await WriteCertificateToFileAsync(
            createdCert,
            path,
            password,
            GetPasswordPathFromCertificatePath(path),
            inBinaryForm,
            includePrivateKey
        );
    }

    private X509Certificate2? LoadCertFromFile(string path, string? password)
    {
        try
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (ext is ".pfx" or ".p12")
            {
                return X509CertificateLoader.LoadPkcs12FromFile(
                    path,
                    password,
                    X509KeyStorageFlags.Exportable
                );
            }
            return X509Certificate2.CreateFromPemFile(path);
        }
        catch (Exception ex)
        {
            LogError(ex, $"Error loading certificate from file {path}");
            return null;
        }
    }

    private static string GetPasswordPathFromCertificatePath(string path)
    {
        return Path.Join(
            Path.GetDirectoryName(path),
            Path.GetFileNameWithoutExtension(path) + "_password.txt"
        );
    }

    private async Task CheckAndSaveCertificateToPathAsync(
        X509Certificate2 cert,
        bool localStore,
        string? path,
        string? password
    )
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        path = ParseAndCreateCertificatePath(path);
        bool inBinaryForm = IsBinaryCertificateFormat(path);
        bool includePrivateKey = ShouldIncludePrivateKey(path);

        X509Certificate2 certToExport = cert;
        if (includePrivateKey)
        {
            certToExport = certStoreService.AddPrivateKeyToCertificate(cert, localStore);
        }

        await WriteCertificateToFileAsync(
            certToExport,
            path,
            password,
            GetPasswordPathFromCertificatePath(path),
            inBinaryForm,
            includePrivateKey
        );
    }

    private async Task WriteCertificateToFileAsync(
        X509Certificate2 certToExport,
        string path,
        string? password,
        string passwordPath,
        bool inBinaryForm,
        bool includePrivateKey
    )
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }

        LogInformation($"Saving certificate to path {path}");
        if (inBinaryForm)
        {
            byte[] certBytes;
            if (includePrivateKey)
            {
                bool passwordWasProvided = !string.IsNullOrWhiteSpace(password);
                password = CertUtils.GetOrGeneratePasswordForCert(password);
                certBytes = certToExport.Export(X509ContentType.Pfx, password);
                if (!passwordWasProvided)
                {
                    await File.WriteAllTextAsync(passwordPath, password);
                    LogInformation($"Certificate private key password saved to {passwordPath}");
                }
            }
            else
            {
                certBytes = certToExport.Export(X509ContentType.Cert);
            }

            await File.WriteAllBytesAsync(path, certBytes);
        }
        else
        {
            string pem = CryptoStaticService.ExportToPEM(certToExport);
            await File.WriteAllTextAsync(path, pem);
        }

        LogInformation($"Certificate saved to {path}");
    }

    private static string ParseAndCreateCertificatePath(string path)
    {
        if (string.IsNullOrWhiteSpace(Path.GetExtension(path)))
        {
            path += ".pfx";
        }

        string? directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(directory) && !Directory.Exists(directory))
        {
            Directory.CreateDirectory(directory);
        }

        return path;
    }

    private static bool IsBinaryCertificateFormat(string path)
    {
        return Path.GetExtension(path).ToLower() switch
        {
            ".pfx" => true,
            ".p12" => true,
            ".der" => true,
            _ => false,
        };
    }

    private static bool ShouldIncludePrivateKey(string path)
    {
        return Path.GetExtension(path).ToLower() switch
        {
            ".pfx" => true,
            ".p12" => true,
            _ => false,
        };
    }

    private static bool IsValidCertificatePathExtension(string path)
    {
        return Path.GetExtension(path).ToLower() switch
        {
            ".pem" => true,
            ".pfx" => true,
            ".p12" => true,
            ".cer" => true,
            ".crt" => true,
            ".der" => true,
            _ => false,
        };
    }

    private void AssertCorrectRenewArgModel(RenewArgModel values)
    {
        AssertRdpSupported(values.RDPCert, values.LocalCertStore);
        AssertIisSupported(values.IISSite, values.LocalCertStore);
        AssertLocalStoreProperties(values.LocalCertStore);

        if (
            string.IsNullOrWhiteSpace(values.Domain) && string.IsNullOrWhiteSpace(values.SourceFile)
        )
        {
            throw new ArgumentException("Either --SubjectName or --SourceFile must be provided.");
        }

        if (!string.IsNullOrWhiteSpace(values.SourceFile) && !File.Exists(values.SourceFile))
        {
            throw new FileNotFoundException(
                $"Source certificate file not found: {values.SourceFile}"
            );
        }

        if (values.KeyLength.HasValue && values.KeyLength != 2048 && values.KeyLength != 4096)
        {
            throw new ArgumentException("Key length must be 2048 or 4096");
        }
    }

    private static void AssertRdpSupported(bool rdpCert, bool localCertStore)
    {
        if (!OperatingSystem.IsWindows() && rdpCert)
        {
            throw new ArgumentException("RDP certificates are only supported on Windows");
        }

        if (rdpCert && !localCertStore)
        {
            throw new ArgumentException(
                "If certificate will be used for RDP it must be stored in the local store"
            );
        }
    }

    private static void AssertIisSupported(string? iisSite, bool localCertStore)
    {
        if (string.IsNullOrWhiteSpace(iisSite))
        {
            return;
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new ArgumentException("IIS certificates are only supported on Windows");
        }

        if (!localCertStore)
        {
            throw new ArgumentException(
                "If certificate will be used for IIS it must be stored in the local store"
            );
        }
    }

    private async Task<int> CreateCertAsync(GenerateArgModel values)
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }

        try
        {
            ValidateGenerateArgModel(values);
            IEZCAClient ezcaClient = new EZCAClientClass(
                _httpClient,
                _logger,
                values.url,
                CreateTokenCredential(values.ClientID, values.ClientSecret, values.TenantID)
            );
            LogInformation($"Getting available CAs");
            AvailableCAModel selectedCA = await GetCAAsync(values.caID, ezcaClient);
            List<string> ekus =
            [
                EZCAConstants.ServerAuthenticationEKU,
                EZCAConstants.ClientAuthenticationEKU,
            ];
            X509Certificate2 createdCertificate = await CreateCertificateAsync(
                values.Domain!,
                values.Domain!,
                values.LocalCertStore,
                selectedCA,
                values.Validity,
                ezcaClient,
                false,
                ekus,
                values.KeyLength,
                "",
                values.KeyProvider,
                null,
                values.Path,
                values.Password
            );
            if (values.RDPCert)
            {
                SetRDPCertificate(createdCertificate.Thumbprint);
            }

            if (!string.IsNullOrWhiteSpace(values.IISSite))
            {
                LogInformation($"Setting IIS certificate");
                SetIISCertificate(createdCertificate, values.IISSite);
            }
        }
        catch (Exception ex)
        {
            LogError(ex, "Error creating certificate for " + values.Domain);
            return 1;
        }

        return 0;
    }

    private void ValidateGenerateArgModel(GenerateArgModel values)
    {
        AssertRdpSupported(values.RDPCert, values.LocalCertStore);
        AssertIisSupported(values.IISSite, values.LocalCertStore);
        AssertLocalStoreProperties(values.LocalCertStore);
        AssertCertificatePathProperties(values.Path);
        if (!IsGuid(values.caID))
        {
            throw new ArgumentException("Please enter a valid CA ID Guid");
        }

        if (string.IsNullOrWhiteSpace(values.Domain))
        {
            values.Domain = GetFQDN();
            if (string.IsNullOrWhiteSpace(values.Domain))
            {
                throw new ArgumentNullException(nameof(values.Domain));
            }
        }

        if (values.KeyLength != 2048 && values.KeyLength != 4096)
        {
            throw new ArgumentException("Key length must be 2048 or 4096");
        }
    }

    private void AssertCertificatePathProperties(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        Path.GetFullPath(path);
        if (string.IsNullOrWhiteSpace(Path.GetExtension(path)))
        {
            path += ".pfx";
        }

        if (!IsValidCertificatePathExtension(path))
        {
            throw new ArgumentException(
                "Invalid certificate file extension, valid extensions are (.pem, .pfx, .p12, .cer, .crt, .der)"
            );
        }
    }

    private static void AssertCanWriteToStore(bool localStore)
    {
        if (localStore && !IsRunningAsRoot() && OperatingSystem.IsLinux())
        {
            string message = "To write to the local store, run the CLI with 'sudo -E'";
            throw new Exception(message);
        }

        if (!localStore && IsRunningAsRoot() && OperatingSystem.IsLinux())
        {
            string message = "To write to the user store, do not run the CLI with sudo";
            throw new Exception(message);
        }

        if (localStore && !IsRunningAsRoot() && OperatingSystem.IsMacOS())
        {
            string message = "To write to the local store, run the CLI with 'sudo'";
            throw new Exception(message);
        }
    }

    private void CheckPreservedUserCredentials()
    {
        string? dbus = Environment.GetEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS");
        if (string.IsNullOrWhiteSpace(dbus) && _logger != null)
        {
            LogWarning(
                "Run 'sudo -E' to preserve user credentials while running as root, proceeding without user credentials"
            );
        }
    }

    private static bool IsRunningAsRoot()
    {
        return string.Equals(Environment.UserName, "root", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<int> CreateDCCertAsync(CreateDCCertificate values)
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }

        try
        {
            bool localStore = true;
            AssertLocalStoreProperties(localStore);
            ValidateCreateDCCertificateModel(values);
            IEZCAClient ezcaClient = new EZCAClientClass(
                _httpClient,
                _logger,
                values.url,
                CreateTokenCredential(values.AzureCLI)
            );
            if (values.KeyLength != 2048 && values.KeyLength != 4096)
            {
                throw new ArgumentException("Key length must be 2048 or 4096");
            }

            // Process additional SubjectAltNames if provided
            List<string>? additionalSANs = null;
            if (!string.IsNullOrWhiteSpace(values.SubjectAltNames))
            {
                additionalSANs = values
                    .SubjectAltNames.Split(',')
                    .Select(san => san.Trim())
                    .Where(san => !string.IsNullOrWhiteSpace(san))
                    .ToList();
            }

            AvailableCAModel selectedCA = new()
            {
                CAID = values.caID,
                TemplateID = values.TemplateID,
            };
            X509Certificate2 createdCertificate = await CreateCertificateAsync(
                values.Domain!,
                values.SubjectName!,
                localStore,
                selectedCA,
                values.Validity,
                ezcaClient,
                true,
                values.EKUs,
                values.KeyLength,
                values.DCGUID,
                values.KeyProvider,
                additionalSANs,
                values.Path,
                values.Password,
                values.DCSid
            );
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating domain controller certificate");
            Console.WriteLine("Error creating certificate: " + ex.Message);
            return 1;
        }

        return 0;
    }

    private void ValidateCreateDCCertificateModel(CreateDCCertificate values)
    {
        AssertCertificatePathProperties(values.Path);
        if (!IsGuid(values.caID))
        {
            throw new ArgumentException("Please enter a valid CA ID Guid");
        }

        if (!IsGuid(values.TemplateID))
        {
            throw new ArgumentException("Please enter a valid Template ID Guid");
        }

        if (string.IsNullOrWhiteSpace(values.Domain))
        {
            values.Domain = GetFQDN();
            if (string.IsNullOrWhiteSpace(values.Domain))
            {
                throw new ArgumentNullException(nameof(values.Domain));
            }
        }

        if (string.IsNullOrWhiteSpace(values.SubjectName))
        {
            values.SubjectName = GetComputerSubjectName();
            if (string.IsNullOrWhiteSpace(values.SubjectName))
            {
                throw new ArgumentNullException(
                    nameof(values.SubjectName),
                    "Please enter a valid Subject Name"
                );
            }
        }

        if (values.EKUs.Count == 0)
        {
            values.EKUs = EZCAConstants.DomainControllerDefaultEKUs;
        }
    }

    private async Task<int> CreateSCEPCertificate(SCEPArgModel values)
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }

        try
        {
            ValidateSCEPArgModel(values);
            string url = values.url!;
            string password = values.SCEPPassword!;
            LogInformation($"Creating SCEP certificate for {values.SubjectName}");
            X509Certificate2 caCert = await GetScepCA(url);
            AsymmetricCipherKeyPair rsaKeyPair = CreateKeyPair($"RSA {values.KeyLength}");
            Pkcs10CertificationRequest request = CreateCSRForScep(values, password, rsaKeyPair);
            return await RequestSCEPCertificateAsync(caCert, rsaKeyPair, request, values);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating SCEP certificate");
            Console.WriteLine("Error creating certificate: " + ex.Message);
            return 1;
        }
    }

    private void ValidateSCEPArgModel(SCEPArgModel values)
    {
        AssertLocalStoreProperties(values.LocalCertStore);
        AssertCertificatePathProperties(values.Path);
        if (string.IsNullOrWhiteSpace(values.SubjectAltNames))
        {
            values.SubjectAltNames = GetFQDN();
            if (string.IsNullOrWhiteSpace(values.SubjectAltNames))
            {
                throw new ArgumentNullException(nameof(values.SubjectAltNames));
            }
        }

        if (string.IsNullOrWhiteSpace(values.SubjectName))
        {
            values.SubjectName = GetComputerSubjectName();
            if (string.IsNullOrWhiteSpace(values.SubjectName))
            {
                throw new ArgumentNullException(
                    nameof(values.SubjectName),
                    "Please enter a valid Subject Name"
                );
            }
        }

        if (values.EKUs is null or { Count: 0 })
        {
            values.EKUs =
            [
                EZCAConstants.ClientAuthenticationEKU,
                EZCAConstants.ServerAuthenticationEKU,
            ];
        }

        if (values.KeyLength != 2048 && values.KeyLength != 4096)
        {
            throw new ArgumentException("Key length must be 2048 or 4096");
        }

        if (string.IsNullOrWhiteSpace(values.url))
        {
            throw new ArgumentNullException(nameof(values.url));
        }

        if (string.IsNullOrWhiteSpace(values.SCEPPassword))
        {
            values.SCEPPassword = Environment.GetEnvironmentVariable("EZCA_SCEP_PASSWORD");
        }
        if (string.IsNullOrWhiteSpace(values.SCEPPassword))
        {
            throw new ArgumentException(
                "SCEP password is required. Provide it via -p / --SCEPPassword or set the EZCA_SCEP_PASSWORD environment variable."
            );
        }
    }

    private void AssertLocalStoreProperties(bool localStore)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            AssertCanWriteToStore(localStore);
        }

        if (localStore && OperatingSystem.IsLinux())
        {
            CheckPreservedUserCredentials();
        }
    }

    private async Task<int> RequestSCEPCertificateAsync(
        X509Certificate2 caCertificate,
        AsymmetricCipherKeyPair rsaKeyPair,
        Pkcs10CertificationRequest request,
        SCEPArgModel values
    )
    {
        try
        {
            X509Certificate bouncyCastleCACert = DotNetUtilities.FromX509Certificate(caCertificate);
            CmsEnvelopedDataGenerator envelopedDataGenerator = new();
            envelopedDataGenerator.AddKeyTransRecipient(bouncyCastleCACert);
            CmsProcessable req = new CmsProcessableByteArray(request.GetDerEncoded());
            CmsEnvelopedData encryptedEnvelope = envelopedDataGenerator.Generate(
                req,
                CmsEnvelopedGenerator.Aes256Cbc
            );
            byte[] encryptedBytes = encryptedEnvelope.GetEncoded();
            //create Signing Key
            AsymmetricCipherKeyPair signingKeyPair = CreateKeyPair($"RSA {values.KeyLength}");
            X509Certificate2 cert = GenerateSelfSignedCertificate(signingKeyPair, "TempCert");
            CmsSigner signer = new(cert);
            AsnEncodedData messageType = new(
                "2.16.840.1.113733.1.9.2",
                DerEncoding.EncodePrintableString("19")
            );
            signer.SignedAttributes.Add(messageType);
            Pkcs9AttributeObject transactionID = new Pkcs9AttributeObject(
                "2.16.840.1.113733.1.9.7",
                DerEncoding.EncodePrintableString(
                    Convert.ToBase64String(SHA512.HashData(cert.GetPublicKey()))
                )
            );
            signer.SignedAttributes.Add(transactionID);
            SecureRandom random = new();
            byte[] nonceBytes = new byte[16]; // Typically a 16-byte nonce
            random.NextBytes(nonceBytes);
            Pkcs9AttributeObject nonce = new Pkcs9AttributeObject(
                "2.16.840.1.113733.1.9.5",
                DerEncoding.EncodeOctet(nonceBytes)
            );
            signer.SignedAttributes.Add(nonce);
            ContentInfo signedContent = new(encryptedBytes);
            SignedCms signedMessage = new(signedContent);
            signedMessage.ComputeSignature(signer);
            byte[] signedBytes = signedMessage.Encode();
            ByteArrayContent content = new(signedBytes);
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(
                "application/x-pki-message"
            );
            HttpResponseMessage response = await _httpClient.PostAsync(values.url, content);
            if (!response.IsSuccessStatusCode)
            {
                throw new Exception(
                    $"Failed to request SCEP certificate: {response.StatusCode} "
                        + await response.Content.ReadAsStringAsync()
                );
            }

            byte[] responseBytes = await response.Content.ReadAsByteArrayAsync();
            return await DecodeAndInstallSCEPCertificate(
                responseBytes,
                rsaKeyPair,
                caCertificate,
                nonceBytes,
                cert,
                values.LocalCertStore,
                values.Path,
                values.Password
            );
        }
        catch (Exception ex)
        {
            LogError(ex, "Error Requesting SCEP certificate");
            return 1;
        }
    }

    private async Task<int> DecodeAndInstallSCEPCertificate(
        byte[] responseBytes,
        AsymmetricCipherKeyPair rsaKeyPair,
        X509Certificate2 caCertificate,
        byte[] nonce,
        X509Certificate2 signingCert,
        bool localStore,
        string? path = null,
        string? password = null
    )
    {
        SignedCms signedResponse = new();
        signedResponse.Decode(responseBytes);
        X509Certificate2Collection caCerts = [caCertificate];
        signedResponse.CheckSignature(caCerts, true);
        List<CryptographicAttributeObject> attributes = signedResponse
            .SignerInfos.Cast<SignerInfo>()
            .SelectMany(si => si.SignedAttributes.Cast<CryptographicAttributeObject>())
            .ToList();
        CryptographicAttributeObject recipientNonce =
            attributes.FirstOrDefault(a => a.Oid.Value == "2.16.840.1.113733.1.9.6")
            ?? throw new Exception("Recipient nonce not found in response");
        if (!nonce.SequenceEqual(recipientNonce.Values[0].RawData.AsSpan()[2..]))
        {
            throw new Exception("Recipient nonce does not match");
        }

        byte[] certBytes = signedResponse.ContentInfo.Content;
        EnvelopedCms cmsResponse = new();
        cmsResponse.Decode(signedResponse.ContentInfo.Content);
        cmsResponse.Decrypt(new X509Certificate2Collection(signingCert));
        X509Certificate2Collection certCollection = [];
        certCollection.Import(cmsResponse.ContentInfo.Content);
        X509Certificate2? cert = certCollection
            .OrderBy(x => x.NotBefore)
            .LastOrDefault(x => !IsCACertificate(x));
        if (cert == null)
        {
            Exception ex = new("No end-entity certificate found in the SCEP response");
            LogError(ex);
            return 1;
        }

        LogInformation(
            $"Installing certificate with subject {cert.Subject} to {CertUtils.StoreString(localStore)}"
        );
        RSA rsaPrivateKey = certStoreService.ConvertToDotnetRSA(
            (RsaPrivateCrtKeyParameters)rsaKeyPair.Private
        );
        cert = cert.CopyWithPrivateKey(rsaPrivateKey);
        certStoreService.InstallCertificateWithPrivateKey(cert, localStore, password);
        LogInformation(
            $"Certificate installed successfully in {CertUtils.StoreString(localStore)} with thumbprint {cert.Thumbprint}"
        );
        await CheckAndSaveCertificateWithPrivateKeyToPathAsync(cert, path, password);
        return 0;
    }

    private static bool IsCACertificate(X509Certificate2 cert)
    {
        X509BasicConstraintsExtension? basicConstraints = (X509BasicConstraintsExtension?)
            cert.Extensions["2.5.29.19"];
        bool isCA = basicConstraints != null && basicConstraints.CertificateAuthority;
        return isCA;
    }

    private X509Certificate2 GenerateSelfSignedCertificate(
        AsymmetricCipherKeyPair keyPair,
        string subjectName,
        int validDays = 2
    )
    {
        // Create the certificate generator
        X509V3CertificateGenerator certGen = new();

        // Set certificate subject and issuer (self-signed so issuer is the same as the subject)
        X509Name issuerName = new($"CN={subjectName}");
        certGen.SetIssuerDN(issuerName);
        certGen.SetSubjectDN(issuerName);

        // Set the certificate's serial number
        BigInteger serialNumber = BigInteger.ProbablePrime(120, new SecureRandom());
        certGen.SetSerialNumber(serialNumber);

        // Set the certificate's validity period
        DateTime notBefore = DateTime.UtcNow.Date;
        DateTime notAfter = notBefore.AddDays(validDays);
        certGen.SetNotBefore(notBefore);
        certGen.SetNotAfter(notAfter);

        // Set the public key for the certificate
        certGen.SetPublicKey(keyPair.Public);

        // Optionally add extensions (like Basic Constraints, Key Usage, etc.)
        certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true)); // Cert is allowed to act as a CA

        // Sign the certificate with the private key
        ISignatureFactory signatureFactory = new Asn1SignatureFactory(
            "SHA256WITHRSA",
            keyPair.Private
        );
        X509Certificate bouncyCastleCert = certGen.Generate(signatureFactory);
        X509Certificate2 cert = X509CertificateLoader.LoadCertificate(
            bouncyCastleCert.GetEncoded()
        );
        RSA rsaPrivateKey = certStoreService.ConvertToDotnetRSA(
            (RsaPrivateCrtKeyParameters)keyPair.Private
        );
        cert = cert.CopyWithPrivateKey(rsaPrivateKey);
        return cert;
    }

    private Pkcs10CertificationRequest CreateCSRForScep(
        SCEPArgModel values,
        string challengePassword,
        AsymmetricCipherKeyPair rsaKeyPair
    )
    {
        AttributePkcs scepPassword = new(
            PkcsObjectIdentifiers.Pkcs9AtChallengePassword,
            new DerSet(new DerPrintableString(challengePassword))
        );
        X509ExtensionsGenerator extensions = new();
        if (!string.IsNullOrWhiteSpace(values.SubjectAltNames))
        {
            GeneralNames subjectAlternateNames = new(
                SubjectAlternativeNameParser.Parse(values.SubjectAltNames)
            );
            extensions.AddExtension(
                X509Extensions.SubjectAlternativeName,
                false,
                subjectAlternateNames
            );
        }

        Asn1Encodable ekus = new ExtendedKeyUsage(
            values.EKUs.Select(oid => new DerObjectIdentifier(oid)).ToArray()
        );
        extensions.AddExtension(X509Extensions.ExtendedKeyUsage, false, ekus);
        //key usage
        extensions.AddExtension(
            X509Extensions.KeyUsage,
            true,
            new KeyUsage(KeyUsage.KeyEncipherment | KeyUsage.DigitalSignature).ToAsn1Object()
        );
        AttributePkcs extensionRequest = new(
            PkcsObjectIdentifiers.Pkcs9AtExtensionRequest,
            new DerSet(extensions.Generate())
        );
        X509Name subjectName = ParseX509Name(values.SubjectName!);
        Pkcs10CertificationRequest request = new(
            "SHA256WITHRSA",
            subjectName,
            rsaKeyPair.Public,
            new DerSet(extensionRequest, scepPassword),
            rsaKeyPair.Private
        );
        return request;
    }

    private X509Name ParseX509Name(string subjectName)
    {
        try
        {
            return new X509Name(subjectName);
        }
        catch
        {
            return new X509Name($"CN={subjectName}");
        }
    }

    private static AsymmetricCipherKeyPair CreateKeyPair(string keyAlgo)
    {
        CryptoApiRandomGenerator randomGenerator = new();
        SecureRandom random = new(randomGenerator);
        if (keyAlgo.Contains("RSA", StringComparison.OrdinalIgnoreCase))
        {
            int strength = int.Parse(keyAlgo.Split(" ")[1]);
            KeyGenerationParameters keyGenerationParameters = new(random, strength);
            RsaKeyPairGenerator keyPairGenerator = new();
            keyPairGenerator.Init(keyGenerationParameters);
            return keyPairGenerator.GenerateKeyPair();
        }

        if (keyAlgo.Contains("ECDSA", StringComparison.OrdinalIgnoreCase))
        {
            ECKeyPairGenerator ecKeyPairGenerator = new();
            ECKeyGenerationParameters ecKeyGenParams;
            if (keyAlgo.Contains("256"))
            {
                ecKeyGenParams = new(SecObjectIdentifiers.SecP256r1, new SecureRandom());
            }
            else if (keyAlgo.Contains("384"))
            {
                ecKeyGenParams = new(SecObjectIdentifiers.SecP384r1, new SecureRandom());
            }
            else
            {
                throw new NotImplementedException($"Algorithm {keyAlgo} not supported");
            }

            ecKeyPairGenerator.Init(ecKeyGenParams);
            return ecKeyPairGenerator.GenerateKeyPair();
        }

        throw new NotImplementedException($"Algorithm {keyAlgo} not supported");
    }

    private async Task<X509Certificate2> GetScepCA(string scepURL)
    {
        HttpResponseMessage caResponse = await _httpClient.GetAsync(
            string.Concat(scepURL, "?operation=GetCACert&message=ca")
        );
        if (!caResponse.IsSuccessStatusCode)
        {
            throw new Exception(
                "Error getting SCEP CA certificate: " + await caResponse.Content.ReadAsStringAsync()
            );
        }

        byte[] caCertData = await caResponse.Content.ReadAsByteArrayAsync();
        X509Certificate2Collection certs = ParseCaCertificateResponse(caCertData);
        X509Certificate2 caCert = SelectIssuingCaCertificate(certs);
        // Validate the chain to ensure we trust the CA
        X509Chain chain = new();
        if (certs.Count > 1)
        {
            // Allow the chain to use the other certs in the bundle (e.g. the root)
            // to build the path even if they are not yet in the system store.
            chain.ChainPolicy.ExtraStore.AddRange(certs);
        }

        if (chain.Build(caCert))
        {
            return caCert;
        }

        throw new Exception(
            "Error building chain for SCEP CA certificate: "
                + chain.ChainStatus[0].StatusInformation
        );
    }

    /// <summary>
    /// Parses the body of a SCEP GetCACert response. The body can be either a
    /// single DER- or PEM-encoded certificate (application/x-x509-ca-cert) or a
    /// PKCS#7 bundle containing the issuing CA and its parents
    /// (application/x-x509-ca-ra-cert). Import() transparently handles all of
    /// these encodings.
    /// </summary>
    internal static X509Certificate2Collection ParseCaCertificateResponse(byte[] caCertData)
    {
        X509Certificate2Collection certs = [];
        certs.Import(caCertData);
        if (certs.Count == 0)
        {
            throw new Exception("No certificate found in the SCEP GetCACert response");
        }

        return certs;
    }

    /// <summary>
    /// Selects the issuing CA certificate from a GetCACert response. When the
    /// response is a PKCS#7 bundle it contains the issuing CA plus its parents;
    /// the issuing CA is the certificate at the bottom of the hierarchy, i.e. the
    /// one whose subject is not the issuer of any other certificate in the bundle.
    /// </summary>
    internal static X509Certificate2 SelectIssuingCaCertificate(X509Certificate2Collection certs)
    {
        if (certs.Count == 1)
        {
            return certs[0];
        }

        foreach (X509Certificate2 candidate in certs)
        {
            bool issuesAnotherCert = certs
                .Cast<X509Certificate2>()
                .Any(other =>
                    !ReferenceEquals(other, candidate)
                    && other.IssuerName.RawData.SequenceEqual(candidate.SubjectName.RawData)
                );
            if (!issuesAnotherCert)
            {
                return candidate;
            }
        }

        return certs[0];
    }

    private string GetComputerSubjectName()
    {
        return SystemInfoUtils.GetComputerSubjectName(systemInfoService);
    }

    private static string GetFQDN(string computerName = "")
    {
        return SystemInfoUtils.GetFQDN(computerName);
    }

    private async Task<int> RegisterDomainAsync(RegisterArgModel values)
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }

        try
        {
            ValidateRegisterArgModel(values);
            EZCAClientClass ezcaClient = new(_httpClient, _logger, values.url);
            LogInformation("Getting available CAs");
            AvailableCAModel selectedCA = await GetCAAsync(values.caID, ezcaClient);
            LogInformation($"Registering domain: {values.Domain}");
            APIResultModel registrationResult = await ezcaClient.RegisterDomainAsync(
                selectedCA,
                values.Domain!
            );
            if (!registrationResult.Success)
            {
                throw new InvalidOperationException(
                    $"Could not register new domain in EZCA {registrationResult.Message}"
                );
            }

            LogInformation($"Successfully registered domain: {values.Domain}");
        }
        catch (Exception ex)
        {
            LogError(ex, "Error registering domain");
            return 1;
        }

        return 0;
    }

    private void ValidateRegisterArgModel(RegisterArgModel values)
    {
        if (!IsGuid(values.caID))
        {
            throw new ArgumentException("Please enter a valid CA ID Guid");
        }

        if (string.IsNullOrWhiteSpace(values.Domain))
        {
            values.Domain = GetFQDN();
            if (string.IsNullOrWhiteSpace(values.Domain))
            {
                throw new ArgumentNullException(nameof(values.Domain));
            }
        }
    }

    private void SetRDPCertificate(string thumbprint)
    {
        systemInfoService.SetRDPCertificate(thumbprint);
    }

    private void SetIISCertificate(X509Certificate2 certificate, string? siteName)
    {
        if (string.IsNullOrWhiteSpace(siteName))
        {
            return;
        }

        APIResultModel result = systemInfoService.SetIISCertificate(
            certificate.Thumbprint,
            siteName
        );
        if (!result.Success)
        {
            throw new InvalidOperationException(result.Message);
        }

        LogInformation(result.Message);
    }

    private async Task<X509Certificate2> CreateCertificateAsync(
        string domain,
        string subjectName,
        bool localStore,
        AvailableCAModel selectedCA,
        int validity,
        IEZCAClient ezcaClient,
        bool dcCertificate,
        List<string> ekus,
        int keyLength,
        string dcGUID = "",
        string keyProvider = "Microsoft Enhanced Cryptographic Provider v1.0",
        List<string>? additionalSubjectAltNames = null,
        string? path = "",
        string? password = null,
        string sid = ""
    )
    {
        if (_logger == null)
        {
            throw new ArgumentNullException(nameof(_logger));
        }

        if (validity <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(validity),
                "Error certificate validity has to be greater than 0"
            );
        }

        if (keyLength != 2048 && keyLength != 4096)
        {
            throw new ArgumentException("Key length must be 2048 or 4096");
        }

        // Start with domain as first SAN
        List<string> subjectAltNames = [domain];

        // Add additional SANs if provided, with deduplication
        if (additionalSubjectAltNames?.Count > 0)
        {
            List<string> newSans = additionalSubjectAltNames
                .Where(san => !subjectAltNames.Contains(san, StringComparer.OrdinalIgnoreCase))
                .ToList();
            subjectAltNames.AddRange(newSans);
        }

        if (
            !subjectName.StartsWith("CN=", StringComparison.InvariantCultureIgnoreCase)
            && !subjectName.StartsWith("CN =", StringComparison.InvariantCultureIgnoreCase)
        )
        {
            subjectName = "CN=" + subjectName;
        }

        LogInformation($"Creating CSR with subject name {subjectName}");
        bool makePrivateKeyExportable = ShouldMakePrivateKeyExportable(path);
        string csr = certStoreService.CreateCSR(
            subjectName,
            subjectAltNames,
            keyLength,
            localStore,
            ekus,
            keyProvider,
            null,
            makePrivateKeyExportable
        );
        X509Certificate2? cert;
        if (dcCertificate)
        {
            LogInformation($"Getting Domain Controller certificate for {domain}");
            cert = await ezcaClient.RequestDCCertificateAsync(
                selectedCA,
                csr,
                subjectName,
                domain,
                validity,
                ekus,
                dcGUID,
                sid
            );
        }
        else
        {
            LogInformation($"Getting certificate for {domain}");
            cert = await ezcaClient.RequestCertificateAsync(selectedCA, csr, domain, validity);
        }

        if (cert != null)
        {
            LogInformation(
                $"Installing Certificate for {domain} with thumbprint {cert.Thumbprint}"
            );
            certStoreService.InstallCertificate(cert, localStore, password);
            LogInformation(
                $"Successfully created certificate for {domain} with thumbprint {cert.Thumbprint}"
            );
            await CheckAndSaveCertificateToPathAsync(cert, localStore, path, password);
            return cert;
        }

        throw new CryptographicException($"Error requesting EZCA certificate for {domain}");
    }

    private static async Task<AvailableCAModel> GetCAAsync(string caID, IEZCAClient ezcaClient)
    {
        AvailableCAModel[]? availableCAs = await ezcaClient.GetAvailableCAsAsync();
        if (availableCAs == null || availableCAs.Length == 0)
        {
            throw new NullReferenceException("Could not find any available CAs in EZCA");
        }

        AvailableCAModel? selectedCA = availableCAs.FirstOrDefault(i => i.CAID == caID);
        if (selectedCA != null)
        {
            return selectedCA;
        }

        throw new ArgumentOutOfRangeException(
            $"No CA with CA ID {caID} was found, make sure you have access to request from this CA"
        );
    }

    private static TokenCredential CreateTokenCredential(
        string clientID,
        string clientSecret,
        string tenantID
    )
    {
        if (
            string.IsNullOrWhiteSpace(clientID)
            || string.IsNullOrWhiteSpace(clientSecret)
            || string.IsNullOrWhiteSpace(tenantID)
        )
        {
            return new DefaultAzureCredential(includeInteractiveCredentials: true);
        }

        return new ClientSecretCredential(tenantID, clientID, clientSecret);
    }

    private static TokenCredential CreateTokenCredential(bool azureCLI)
    {
        if (azureCLI)
        {
            return new AzureCliCredential();
        }

        return new DefaultAzureCredential(includeInteractiveCredentials: true);
    }

    private ILogger CreateLogger(string? appInsightsKey)
    {
        IServiceCollection services = new ServiceCollection();
        services.AddLogging(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Information);
            if (!string.IsNullOrWhiteSpace(appInsightsKey))
            {
                builder.AddApplicationInsights(
                    configureTelemetryConfiguration: (config) =>
                        config.ConnectionString = appInsightsKey,
                    configureApplicationInsightsLoggerOptions: (_) => { }
                );
            }

            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                builder.AddEventLog();
            }
            else
            {
                builder.AddConsole();
            }
        });
        if (!string.IsNullOrWhiteSpace(appInsightsKey))
        {
            services.AddSingleton<TelemetryClient>();
        }

        IServiceProvider serviceProvider = services.BuildServiceProvider();
        if (!string.IsNullOrWhiteSpace(appInsightsKey))
        {
            _telemetryClient = serviceProvider.GetRequiredService<TelemetryClient>();
        }

        return serviceProvider.GetRequiredService<ILogger<Program>>();
    }

    private static bool IsGuid(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        return Guid.TryParse(value, out _);
    }

    private static List<X509SubjectAlternativeName> GetSubjectAlternativeNames(
        X509Certificate2 certificate
    )
    {
        List<X509SubjectAlternativeName> subjectAlternativeNames = new();

        // Convert X509Certificate2 to Bouncy Castle X509Certificate
        X509CertificateParser parser = new();
        X509Certificate bcCert = parser.ReadCertificate(certificate.RawData);

        // Get the SubjectAlternativeNames extension
        Asn1OctetString sanExtension = bcCert.GetExtensionValue(
            X509Extensions.SubjectAlternativeName
        );

        if (sanExtension != null)
        {
            Asn1Object asn1Object = X509ExtensionUtilities.FromExtensionValue(sanExtension);
            GeneralNames generalNames = GeneralNames.GetInstance(asn1Object);

            foreach (GeneralName generalName in generalNames.GetNames())
            {
                X509SubjectAlternativeName x509SubjectAlternativeName = new();
                switch (generalName.TagNo)
                {
                    case GeneralName.Rfc822Name:
                        x509SubjectAlternativeName.Type = SANTypes.Rfc822Name;
                        x509SubjectAlternativeName.Value = generalName.Name.ToString() ?? "";
                        break;
                    case GeneralName.DnsName:
                        x509SubjectAlternativeName.Type = SANTypes.DNSName;
                        x509SubjectAlternativeName.Value = generalName.Name.ToString() ?? "";
                        break;
                    case GeneralName.UniformResourceIdentifier:
                        x509SubjectAlternativeName.Type = SANTypes.URI;
                        x509SubjectAlternativeName.Value = generalName.Name.ToString() ?? "";
                        break;
                    case GeneralName.DirectoryName:
                        x509SubjectAlternativeName.Type = SANTypes.DirectoryName;
                        x509SubjectAlternativeName.Value = ((X509Name)generalName.Name).ToString();
                        break;
                    case GeneralName.IPAddress:
                        x509SubjectAlternativeName.Type = SANTypes.IPAddress;
                        x509SubjectAlternativeName.Value = string.Join(
                            ".",
                            ((DerOctetString)generalName.Name).GetOctets()
                        );
                        break;
                    case GeneralName.OtherName:
                        x509SubjectAlternativeName.Type = SANTypes.OtherName;
                        Asn1Sequence sequence = Asn1Sequence.GetInstance(generalName.Name);
                        DerObjectIdentifier oid = DerObjectIdentifier.GetInstance(sequence[0]);
                        if (oid.Id == "1.3.6.1.4.1.311.20.2.3") // OID for UPN
                        {
                            DerUtf8String upn = DerUtf8String.GetInstance(
                                Asn1TaggedObject.GetInstance(sequence[1]).GetBaseObject()
                            );
                            x509SubjectAlternativeName.Value = upn.GetString();
                        }
                        else
                        {
                            x509SubjectAlternativeName.Value = generalName.Name.ToString() ?? "";
                        }

                        break;
                    default:
                        x509SubjectAlternativeName.Type = SANTypes.Unknown;
                        x509SubjectAlternativeName.Value = generalName.Name.ToString() ?? "";
                        break;
                }

                subjectAlternativeNames.Add(x509SubjectAlternativeName);
            }
        }

        return subjectAlternativeNames;
    }

    private void LogInformation(string message)
    {
        ArgumentNullException.ThrowIfNull(_logger);
        _logger.LogInformation(message);
        Console.WriteLine(message);
    }

    private void LogWarning(string message)
    {
        ArgumentNullException.ThrowIfNull(_logger);
        _logger.LogWarning(message);
        Console.WriteLine(message);
    }

    private void LogError(Exception ex, string? message = null)
    {
        ArgumentNullException.ThrowIfNull(_logger);
        if (string.IsNullOrWhiteSpace(message))
        {
            message = ex.Message;
        }

        _logger.LogError(ex, message);
        Console.WriteLine($"{message}: {ex}");
    }
}
