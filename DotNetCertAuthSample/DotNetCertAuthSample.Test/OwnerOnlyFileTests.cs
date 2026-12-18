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

    /// <summary>
    /// An existing file was placed, and its permissions set, by whoever runs the service that
    /// reads it, so a renewal rewrites it in place and leaves those permissions alone.
    /// </summary>
    [Fact]
    public void An_Existing_File_Is_Rewritten_In_Place_And_Keeps_Its_Permissions()
    {
        string path = Path.Combine(_root, "shared.pfx");
        File.WriteAllText(path, "old content");
        UnixFileMode? modeBefore = null;
        string? aclBefore = null;
        if (OperatingSystem.IsWindows())
        {
            aclBefore = new FileInfo(path)
                .GetAccessControl()
                .GetSecurityDescriptorSddlForm(
                    System.Security.AccessControl.AccessControlSections.Access
                );
        }
        else
        {
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead
            );
            modeBefore = File.GetUnixFileMode(path);
        }

        OwnerOnlyFile.WriteAllBytes(path, [1, 2, 3]);

        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(
                aclBefore,
                new FileInfo(path)
                    .GetAccessControl()
                    .GetSecurityDescriptorSddlForm(
                        System.Security.AccessControl.AccessControlSections.Access
                    )
            );
        }
        else
        {
            Assert.Equal(modeBefore, File.GetUnixFileMode(path));
        }
        Assert.Single(Directory.GetFiles(_root));
    }

    [Fact]
    public void A_Symbolic_Link_Is_Followed()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Creating a symbolic link on Windows needs a privilege tests do not have.");
        }
        string target = Path.Combine(_root, "real.pfx");
        File.WriteAllText(target, "old content");
        string link = Path.Combine(_root, "link.pfx");
        File.CreateSymbolicLink(link, target);

        OwnerOnlyFile.WriteAllBytes(link, [4, 5, 6]);

        Assert.Equal(new byte[] { 4, 5, 6 }, File.ReadAllBytes(target));
        Assert.NotNull(new FileInfo(link).LinkTarget);
    }

    /// <summary>
    /// A link to a file that does not exist yet reads as an existing file in .NET; the file it
    /// leads to is new, so it is created owner-only.
    /// </summary>
    [Fact]
    public void A_Link_To_A_Missing_File_Creates_It_Owner_Only()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Creating a symbolic link on Windows needs a privilege tests do not have.");
        }
        string target = Path.Combine(_root, "release", "app.pfx");
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        string link = Path.Combine(_root, "app.pfx");
        File.CreateSymbolicLink(link, target);

        OwnerOnlyFile.WriteAllBytes(link, [7, 8, 9]);

        Assert.Equal(new byte[] { 7, 8, 9 }, File.ReadAllBytes(target));
        OwnerOnlyAssert.File(target);
        Assert.NotNull(new FileInfo(link).LinkTarget);
    }

    /// <summary>
    /// Only the folder that holds the key is closed. A missing parent such as D:\apps or
    /// /opt/app may later hold things other accounts must reach, and the key is protected
    /// without it.
    /// </summary>
    [Fact]
    public void A_New_Folder_Is_Owner_Only_But_Its_Missing_Parents_Are_Not()
    {
        string parent = Path.Combine(_root, "a");
        string path = Path.Combine(parent, "b");

        OwnerOnlyFile.CreateDirectory(path);

        OwnerOnlyAssert.Directory(path);
        OwnerOnlyAssert.DirectoryNotOwnerOnly(parent);
    }

    /// <summary>
    /// On a share the owner-only ACL would name the file server's own accounts, locking out the
    /// computer account a SYSTEM renewal reaches it as, so share paths keep the share's ACL.
    /// </summary>
    [Theory]
    [InlineData(@"\\fileserver\certs\app.pfx", true)]
    [InlineData(@"\\fileserver.contoso.com\certs$\sub\app_password.txt", true)]
    [InlineData(@"\\?\UNC\fileserver\certs\app.pfx", true)]
    [InlineData(@"C:\certs\app.pfx", false)]
    public void Share_Paths_Are_Recognised(string path, bool expected)
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Only Windows writes an ACL that a share would misread.");
        }
        Assert.Equal(expected, OwnerOnlyFile.IsWindowsNetworkPath(path));
    }

    [Fact]
    public void A_Local_Path_Is_Not_A_Share()
    {
        Assert.False(OwnerOnlyFile.IsWindowsNetworkPath(Path.Combine(_root, "local.pfx")));
        Assert.False(
            OwnerOnlyFile.IsWindowsNetworkPath(Path.Combine(_root, "new", "deeper", "local.pfx"))
        );
        if (OperatingSystem.IsWindows())
        {
            Assert.False(
                OwnerOnlyFile.IsWindowsNetworkPath(@"\\?\" + Path.Combine(_root, "x.pfx"))
            );
        }
    }

    /// <summary>
    /// A real share, reached through every form a path to it can take: Windows resolves where
    /// the nearest existing folder really is, so the form does not matter. Uses the machine's
    /// own administrative share, so it needs an account that can open it.
    /// </summary>
    [Fact]
    public void A_Real_Share_Is_Recognised_In_Every_Form()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows shares only.");
        }
        string drive = Path.GetPathRoot(_root)!.TrimEnd('\\').TrimEnd(':');
        string shareRoot = $@"\\localhost\{drive}$";
        if (!Directory.Exists(shareRoot))
        {
            Assert.Skip($"{shareRoot} cannot be opened by this account.");
        }
        string relative = _root[Path.GetPathRoot(_root)!.Length..];
        string onShare = Path.Combine(shareRoot, relative, "new", "app.pfx");

        Assert.True(OwnerOnlyFile.IsWindowsNetworkPath(onShare));
        Assert.True(
            OwnerOnlyFile.IsWindowsNetworkPath(
                Path.Combine($@"\\?\UNC\localhost\{drive}$", relative, "app.pfx")
            )
        );
        // Nothing in this form's text says share, and it names no drive: only asking Windows
        // where the folder really is shows that it leads to one.
        Assert.True(
            OwnerOnlyFile.IsWindowsNetworkPath(
                Path.Combine(
                    $@"\\?\GLOBALROOT\Device\Mup\localhost\{drive}$",
                    relative,
                    "new",
                    "app.pfx"
                )
            )
        );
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
