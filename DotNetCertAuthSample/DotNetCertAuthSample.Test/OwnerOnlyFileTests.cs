using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Managers;
using DotNetCertAuthSample.Models;
using DotNetCertAuthSample.Services;
using EZCAClient.Models;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Files holding a private key or its password (a PFX written by --Path, the password file next
/// to it) must be readable by their owner only from the moment they exist, including when they
/// replace a file that was readable by everyone.
/// </summary>
public sealed class OwnerOnlyFileTests : IDisposable
{
    private readonly string _root = Path.Combine(
        Path.GetTempPath(),
        "ezca-owner-only-" + Guid.NewGuid().ToString("N")
    );

    public OwnerOnlyFileTests()
    {
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        Directory.Delete(_root, recursive: true);
    }

    [Fact]
    public void A_New_File_Is_Owner_Only_And_Holds_The_Content()
    {
        string path = Path.Combine(_root, "secret.txt");

        OwnerOnlyFile.WriteAllText(path, "s3cret");

        Assert.Equal("s3cret", File.ReadAllText(path));
        OwnerOnlyAssert.File(path);
        Assert.Single(Directory.GetFiles(_root));
    }

    [Fact]
    public void An_Existing_Open_File_Is_Replaced_By_An_Owner_Only_One()
    {
        string path = Path.Combine(_root, "secret.pfx");
        File.WriteAllText(path, "old content that anyone could read");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead
                    | UnixFileMode.UserWrite
                    | UnixFileMode.GroupRead
                    | UnixFileMode.OtherRead
            );
        }
        OwnerOnlyAssert.NotOwnerOnly(path);

        OwnerOnlyFile.WriteAllBytes(path, [1, 2, 3]);

        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
        OwnerOnlyAssert.File(path);
    }

    [Fact]
    public void New_Folders_Are_Owner_Only()
    {
        string path = Path.Combine(_root, "a", "b");

        OwnerOnlyFile.CreateDirectory(path);

        OwnerOnlyAssert.Directory(path);
    }

    private static CertificateManager CreateManager()
    {
        CertificateManager manager = new(new NoCertStore(), new NoSystemInfo(), new NoSettings());
        manager.InitializeManager(new RenewArgModel());
        return manager;
    }

    [Fact]
    public async Task A_Pfx_Saved_With_Path_And_Its_Password_File_Are_Owner_Only()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Path CA");
        using X509Certificate2 issued = TestCertificates.IssueLeaf(
            ca,
            "path.owner-only.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(90)
        );
        string folder = Path.Combine(_root, "new-folder");
        string pfxPath = Path.Combine(folder, "site.pfx");

        await CreateManager()
            .CheckAndSaveCertificateWithPrivateKeyToPathAsync(issued, pfxPath, null);

        OwnerOnlyAssert.Directory(folder);
        OwnerOnlyAssert.File(pfxPath);
        string passwordPath = Path.Combine(folder, "site_password.txt");
        OwnerOnlyAssert.File(passwordPath);
        using X509Certificate2 reopened = X509CertificateLoader.LoadPkcs12FromFile(
            pfxPath,
            File.ReadAllText(passwordPath)
        );
        Assert.True(reopened.HasPrivateKey);
    }

    [Fact]
    public async Task A_Certificate_Without_Its_Key_Keeps_Ordinary_Permissions()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Path CA");
        using X509Certificate2 issued = TestCertificates.IssueLeaf(
            ca,
            "path.public.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(90)
        );
        string cerPath = Path.Combine(_root, "public-folder", "site.cer");

        await CreateManager()
            .CheckAndSaveCertificateWithPrivateKeyToPathAsync(issued, cerPath, null);

        Assert.True(File.Exists(cerPath));
        OwnerOnlyAssert.NotOwnerOnly(cerPath);
    }

    private sealed class NoSettings : ISettingsService
    {
        public SettingsModel GetSettings(Microsoft.Extensions.Logging.ILogger logger) =>
            throw new NotSupportedException();

        public void SaveSettings(
            SettingsModel settings,
            Microsoft.Extensions.Logging.ILogger? logger
        ) => throw new NotSupportedException();
    }

    private sealed class NoSystemInfo : ISystemInfoService
    {
        public string? GetComputerDistinguishedName(string computerName) =>
            throw new NotSupportedException();

        public void SetRDPCertificate(string thumbprint) => throw new NotSupportedException();

        public APIResultModel CheckIfRDPCertAndRenew(string oldThumbprint, string newThumbprint) =>
            throw new NotSupportedException();

        public APIResultModel SetIISCertificate(string thumbprint, string? siteName) =>
            throw new NotSupportedException();

        public APIResultModel CheckIfIISCertAndRenew(string oldThumbprint, string newThumbprint) =>
            throw new NotSupportedException();
    }

    private sealed class NoCertStore : RecordingCertStoreServiceBase { }
}
