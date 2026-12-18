using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Checks that a file or folder can only be read by its owner: mode 0600 (0700 for a folder)
/// on Unix, and on Windows an ACL that inherits nothing and grants only the current account,
/// SYSTEM and Administrators.
/// </summary>
internal static class OwnerOnlyAssert
{
    public static void File(string path)
    {
        Assert.True(System.IO.File.Exists(path), $"{path} does not exist");
        if (OperatingSystem.IsWindows())
        {
            AssertWindowsAcl(new FileInfo(path).GetAccessControl());
            return;
        }
        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite,
            System.IO.File.GetUnixFileMode(path)
        );
    }

    public static void Directory(string path)
    {
        Assert.True(System.IO.Directory.Exists(path), $"{path} does not exist");
        if (OperatingSystem.IsWindows())
        {
            AssertWindowsAcl(new DirectoryInfo(path).GetAccessControl());
            return;
        }
        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
            System.IO.File.GetUnixFileMode(path)
        );
    }

    /// <summary>The opposite, for files that are meant to stay readable by others.</summary>
    public static void NotOwnerOnly(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.False(new FileInfo(path).GetAccessControl().AreAccessRulesProtected);
            return;
        }
        Assert.NotEqual(
            UnixFileMode.UserRead | UnixFileMode.UserWrite,
            System.IO.File.GetUnixFileMode(path)
        );
    }

    public static void DirectoryNotOwnerOnly(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.False(new DirectoryInfo(path).GetAccessControl().AreAccessRulesProtected);
            return;
        }
        Assert.True(
            (
                System.IO.File.GetUnixFileMode(path)
                & (UnixFileMode.OtherRead | UnixFileMode.OtherExecute)
            ) != 0,
            $"{path} is closed to other accounts"
        );
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void AssertWindowsAcl(FileSystemSecurity security)
    {
        Assert.True(security.AreAccessRulesProtected, "the ACL still inherits from its folder");
        HashSet<SecurityIdentifier> allowed =
        [
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        ];
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            allowed.Add(identity.User!);
        }

        AuthorizationRuleCollection rules = security.GetAccessRules(
            true,
            true,
            typeof(SecurityIdentifier)
        );
        Assert.NotEmpty(rules);
        foreach (FileSystemAccessRule rule in rules)
        {
            Assert.False(rule.IsInherited, $"{rule.IdentityReference} is inherited");
            Assert.Contains((SecurityIdentifier)rule.IdentityReference, allowed);
        }
    }
}
