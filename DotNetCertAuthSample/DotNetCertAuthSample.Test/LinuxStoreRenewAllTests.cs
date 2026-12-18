using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Services;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// renewAll on Linux. The client keeps Linux certificates as PFX files with a password file next
/// to each, not in a .NET X509Store, so renewAll has to look for them there, and without a
/// password, since it never asks for one. The store runs from temporary folders here, so these
/// run on any platform; on Linux they also check the file modes.
/// </summary>
public sealed class LinuxStoreRenewAllTests : IDisposable
{
    private readonly string _root = Path.Combine(
        Path.GetTempPath(),
        "ezca-linux-store-" + Guid.NewGuid().ToString("N")
    );
    private readonly string _userStore;
    private readonly string _machineStore;

    public LinuxStoreRenewAllTests()
    {
        _userStore = Path.Combine(_root, "user", "keytos", "certs");
        _machineStore = Path.Combine(_root, "machine", "keytos", "certs");
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private LinuxStoreService CreateStore() => new(_userStore, _machineStore);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RenewAll_Finds_The_Certificates_The_Store_Installed(bool localStore)
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Linux Store CA");
        using X509Certificate2 otherCa = TestCertificates.CreateCa("ZZ Other Linux CA");
        using X509Certificate2 issued = TestCertificates.IssueLeaf(
            ca,
            "issued.linux.test",
            DateTimeOffset.UtcNow.AddDays(-80),
            DateTimeOffset.UtcNow.AddDays(10)
        );
        using X509Certificate2 unrelated = TestCertificates.IssueLeaf(
            otherCa,
            "unrelated.linux.test",
            DateTimeOffset.UtcNow.AddDays(-80),
            DateTimeOffset.UtcNow.AddDays(10)
        );
        LinuxStoreService store = CreateStore();
        // Installed the way create and renew install them: no password, so one is generated
        // and saved next to the PFX.
        store.WriteCertificateWithPrivateKeyToStore(issued, localStore);
        store.WriteCertificateWithPrivateKeyToStore(unrelated, localStore);
        UnifiedCertStoreService certService = new(store);

        List<X509Certificate2> found = certService.GetCertificatesIssuedByCaSki(
            TestCertificates.GetSubjectKeyIdentifier(ca),
            localStore
        );

        X509Certificate2 match = Assert.Single(found);
        Assert.Equal(issued.Thumbprint, match.Thumbprint);
        // renewAll renews with the old certificate's key, so it has to come back with it.
        Assert.True(match.HasPrivateKey);
    }

    /// <summary>
    /// A machine nothing was installed on yet has no store folder. renewAll on it has nothing to
    /// renew, which is not an error.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_Store_That_Does_Not_Exist_Yet_Is_Empty(bool localStore)
    {
        LinuxStoreService store = CreateStore();

        Assert.Empty(
            new UnifiedCertStoreService(store).GetCertificatesIssuedByCaSki("0A1B2C", localStore)
        );
        Assert.Empty(store.GetAllCertificatesInStore(localStore));
        Assert.Empty(store.FindCertificatesBySubject("CN=anything", localStore));
        Assert.False(Directory.Exists(_root));
    }

    /// <summary>
    /// A store that exists but cannot be read is not an empty store: a renewAll that cannot see
    /// its certificates has to fail where a scheduler can see it, not report nothing to renew.
    /// </summary>
    [Fact]
    public void A_Store_That_Cannot_Be_Read_Is_An_Error()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
        {
            Assert.Skip("Needs Unix permissions that apply to the running account.");
            return;
        }
        Directory.CreateDirectory(_userStore);
        string parent = Path.GetDirectoryName(_userStore)!;
        UnixFileMode before = File.GetUnixFileMode(parent);
        File.SetUnixFileMode(parent, UnixFileMode.None);
        try
        {
            Assert.Throws<UnauthorizedAccessException>(() =>
                CreateStore().GetAllCertificatesInStore(false)
            );
        }
        finally
        {
            File.SetUnixFileMode(parent, before);
        }
    }

    /// <summary>One file the account cannot open does not hide the rest of the store.</summary>
    [Fact]
    public void A_File_That_Cannot_Be_Opened_Is_Skipped()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Creating a symbolic link on Windows needs a privilege tests do not have.");
        }
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Linux Store CA");
        using X509Certificate2 issued = TestCertificates.IssueLeaf(
            ca,
            "readable.linux.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(90)
        );
        LinuxStoreService store = CreateStore();
        store.WriteCertificateWithPrivateKeyToStore(issued, false);
        File.CreateSymbolicLink(
            Path.Combine(_userStore, "0000000000000000000000000000000000000000.pfx"),
            Path.Combine(_root, "gone.pfx")
        );

        X509Certificate2Collection all = store.GetAllCertificatesInStore(false);

        Assert.Equal(issued.Thumbprint, Assert.Single(all).Thumbprint);
    }

    [Fact]
    public void RenewAll_Leaves_Out_And_Removes_Certificates_Expired_Long_Ago()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Linux Store CA");
        using X509Certificate2 current = TestCertificates.IssueLeaf(
            ca,
            "current.linux.test",
            DateTimeOffset.UtcNow.AddDays(-80),
            DateTimeOffset.UtcNow.AddDays(10)
        );
        using X509Certificate2 longExpired = TestCertificates.IssueLeaf(
            ca,
            "expired.linux.test",
            DateTimeOffset.UtcNow.AddDays(-200),
            DateTimeOffset.UtcNow.AddDays(-60)
        );
        LinuxStoreService store = CreateStore();
        store.WriteCertificateWithPrivateKeyToStore(current, false);
        store.WriteCertificateWithPrivateKeyToStore(longExpired, false);

        List<X509Certificate2> found = new UnifiedCertStoreService(
            store
        ).GetCertificatesIssuedByCaSki(TestCertificates.GetSubjectKeyIdentifier(ca), false);

        Assert.Equal(current.Thumbprint, Assert.Single(found).Thumbprint);
        Assert.False(File.Exists(Path.Combine(_userStore, $"{longExpired.Thumbprint}.pfx")));
        Assert.False(
            File.Exists(Path.Combine(_userStore, $"{longExpired.Thumbprint}_password.txt"))
        );
        Assert.True(File.Exists(Path.Combine(_userStore, $"{current.Thumbprint}.pfx")));
        // The expired certificate's key is set aside, not destroyed, and still opens.
        string archive = Path.Combine(_userStore, "expired");
        OwnerOnlyAssert.Directory(archive);
        using X509Certificate2 archived = X509CertificateLoader.LoadPkcs12FromFile(
            Path.Combine(archive, $"{longExpired.Thumbprint}.pfx"),
            File.ReadAllText(Path.Combine(archive, $"{longExpired.Thumbprint}_password.txt"))
        );
        Assert.True(archived.HasPrivateKey);
        Assert.Empty(
            new UnifiedCertStoreService(store)
                .GetCertificatesIssuedByCaSki(TestCertificates.GetSubjectKeyIdentifier(ca), false)
                .Where(cert => cert.Thumbprint == longExpired.Thumbprint)
        );
    }

    [Fact]
    public void A_Search_With_A_Password_Still_Opens_Files_Saved_With_Their_Own()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Linux Store CA");
        using X509Certificate2 withGivenPassword = TestCertificates.IssueLeaf(
            ca,
            "given.linux.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(90)
        );
        using X509Certificate2 withGeneratedPassword = TestCertificates.IssueLeaf(
            ca,
            "generated.linux.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(90)
        );
        LinuxStoreService store = CreateStore();
        store.WriteCertificateWithPrivateKeyToStore(withGivenPassword, false, "Given-Password-1");
        store.WriteCertificateWithPrivateKeyToStore(withGeneratedPassword, false);

        X509Certificate2Collection all = store.GetAllCertificatesInStore(false, "Given-Password-1");

        Assert.Equal(
            new[] { withGivenPassword.Thumbprint, withGeneratedPassword.Thumbprint }.Order(),
            all.Select(cert => cert.Thumbprint).Order()
        );
    }

    [Fact]
    public void Renew_With_An_Issuer_Picks_The_Subject_From_The_Linux_Store()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Linux Store CA");
        using X509Certificate2 other = TestCertificates.IssueLeaf(
            ca,
            "other.linux.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(300)
        );
        using X509Certificate2 target = TestCertificates.IssueLeaf(
            ca,
            "target.linux.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(60)
        );
        LinuxStoreService store = CreateStore();
        store.WriteCertificateWithPrivateKeyToStore(other, false, "Store-Password-1");
        store.WriteCertificateWithPrivateKeyToStore(target, false, "Store-Password-1");

        X509Certificate2 selected = CertUtils.GetCertFromStore(
            store,
            "target.linux.test",
            false,
            "ZZ Linux Store CA",
            password: "Store-Password-1"
        );

        Assert.Equal(target.Thumbprint, selected.Thumbprint);
    }

    [Fact]
    public void The_Store_Writes_Its_Files_Owner_Only()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa("ZZ Linux Store CA");
        using X509Certificate2 issued = TestCertificates.IssueLeaf(
            ca,
            "private.linux.test",
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(90)
        );

        CreateStore().WriteCertificateWithPrivateKeyToStore(issued, false);

        OwnerOnlyAssert.Directory(_userStore);
        OwnerOnlyAssert.File(Path.Combine(_userStore, $"{issued.Thumbprint}.pfx"));
        OwnerOnlyAssert.File(Path.Combine(_userStore, $"{issued.Thumbprint}_password.txt"));
    }
}
