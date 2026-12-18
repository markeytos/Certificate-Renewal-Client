using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DotNetCertAuthSample.Services;

/// <summary>
/// Writes files that hold a private key or the password protecting one. A file this creates is
/// readable by its owner only from the moment it exists: on Unix with mode 0600, on Windows with
/// a protected ACL for the current account, SYSTEM and Administrators. Setting permissions after
/// writing would leave a window in which another local user can open the file and keep the
/// handle, and a new file in an existing folder would otherwise inherit that folder's
/// permissions (C:\ grants every user read access).
///
/// On a Windows network share the file takes the share's permissions instead (see
/// IsWindowsNetworkPath).
///
/// A file that already exists is rewritten in place and keeps its owner, permissions and ACL,
/// and a symbolic link is followed. Those were set by whoever placed the file there, typically
/// so that the service using the key can read it, and replacing them would lock that service
/// out at its next restart.
/// </summary>
public static class OwnerOnlyFile
{
    public static void WriteAllText(string path, string content)
    {
        WriteAllBytes(path, new UTF8Encoding(false).GetBytes(content));
    }

    public static void WriteAllBytes(string path, byte[] content)
    {
        string? newFilePath = GetNewFilePath(path);
        if (newFilePath == null || IsWindowsNetworkPath(newFilePath))
        {
            File.WriteAllBytes(path, content);
            return;
        }

        path = newFilePath;
        FileStream stream = CreateNew(path);
        try
        {
            using (stream)
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }
        }
        catch
        {
            // The file is ours and incomplete; leaving it would look like a usable key.
            try
            {
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The original failure is the one worth reporting.
            }
            throw;
        }
    }

    /// <summary>
    /// Where a new file has to be created for <paramref name="path"/>, or null when it names a
    /// file that exists. A symbolic link whose target does not exist yet counts as missing, and
    /// its target is the file to create: .NET reports such a link as an existing file, and
    /// writing through it would create the target with default permissions.
    /// </summary>
    private static string? GetNewFilePath(string path)
    {
        FileInfo file = new(path);
        if (file.LinkTarget == null)
        {
            return file.Exists ? null : path;
        }

        FileSystemInfo? target = file.ResolveLinkTarget(returnFinalTarget: true);
        if (target == null)
        {
            return file.Exists ? null : path;
        }
        return target.Exists ? null : target.FullName;
    }

    /// <summary>
    /// Creates the folder readable by its owner only, the way "mkdir -p" followed by "chmod 700"
    /// would. Missing parents get ordinary permissions: the key is already protected by this
    /// folder and by its own file, and a parent such as D:\apps or /opt/app may later hold
    /// things other accounts have to reach. A folder that already exists is left as it is: it
    /// may be shared on purpose, and the files written into it protect themselves.
    /// </summary>
    public static void CreateDirectory(string path)
    {
        if (Directory.Exists(path))
        {
            return;
        }

        string fullPath = Path.GetFullPath(path);
        if (IsWindowsNetworkPath(fullPath))
        {
            Directory.CreateDirectory(fullPath);
            return;
        }
        string? parent = Path.GetDirectoryName(
            fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
        );
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        if (OperatingSystem.IsWindows())
        {
            new DirectoryInfo(fullPath).Create(CreateWindowsDirectorySecurity());
        }
        else
        {
            Directory.CreateDirectory(
                fullPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            );
        }
    }

    /// <summary>
    /// Whether <paramref name="path"/> leads to a share. The owner-only ACL names SYSTEM,
    /// Administrators and the local account, which on the file server mean its own accounts: a
    /// scheduled renewal running as SYSTEM reaches the share as the computer account, which would
    /// not be in the list, so it could create the file once and never rewrite it. Files there
    /// take the share's permissions, as they always did.
    ///
    /// A path written as a share, or on a mapped network drive, is decided without touching the
    /// network, so an unreachable server costs no timeouts. Otherwise Windows is asked where the
    /// nearest existing folder on the path really is, which follows every symbolic link and
    /// junction along the way and accepts any path prefix: anything on a share comes back as
    /// \\?\UNC\server\share.
    /// </summary>
    internal static bool IsWindowsNetworkPath(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return false;
        }

        // A path written as a share cannot lead anywhere else; deciding it from the text keeps
        // an unreachable server from costing a network timeout at every level below.
        if (IsUncPath(fullPath) || IsOnNetworkDrive(fullPath))
        {
            return true;
        }

        // Where a folder cannot be resolved (no access to its attributes, say), the next one up
        // is tried: the nearest folder that resolves still shows where the path leads.
        for (
            string? level = fullPath;
            !string.IsNullOrEmpty(level);
            level = Path.GetDirectoryName(level)
        )
        {
            if (!Directory.Exists(level))
            {
                continue;
            }
            string? finalPath = GetFinalPath(level);
            if (finalPath != null)
            {
                return IsUncPath(finalPath);
            }
        }

        return false;
    }

    /// <summary>
    /// Whether the path starts with the letter of a mapped network drive, written plainly
    /// (Z:\...) or with a device prefix (\\?\Z:\...).
    /// </summary>
    private static bool IsOnNetworkDrive(string fullPath)
    {
        string withoutPrefix =
            fullPath.StartsWith(@"\\?\", StringComparison.Ordinal)
            || fullPath.StartsWith(@"\\.\", StringComparison.Ordinal)
                ? fullPath[4..]
                : fullPath;
        if (
            withoutPrefix.Length < 2
            || withoutPrefix[1] != ':'
            || !char.IsAsciiLetter(withoutPrefix[0])
        )
        {
            return false;
        }
        try
        {
            return new DriveInfo(withoutPrefix[..1]).DriveType == DriveType.Network;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool IsUncPath(string path) =>
        path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith(@"\\.\UNC\", StringComparison.OrdinalIgnoreCase)
        || (
            path.StartsWith(@"\\", StringComparison.Ordinal)
            && !path.StartsWith(@"\\?\", StringComparison.Ordinal)
            && !path.StartsWith(@"\\.\", StringComparison.Ordinal)
        );

    /// <summary>
    /// The path Windows resolves <paramref name="directory"/> to, links and drive mappings
    /// followed, or null when it cannot tell.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static string? GetFinalPath(string directory)
    {
        const uint FileReadAttributes = 0x80;
        const uint ShareAll = 0x7;
        const uint OpenExisting = 3;
        const uint BackupSemantics = 0x02000000;
        using SafeFileHandle handle = NativeMethods.CreateFileW(
            directory,
            FileReadAttributes,
            ShareAll,
            IntPtr.Zero,
            OpenExisting,
            BackupSemantics,
            IntPtr.Zero
        );
        if (handle.IsInvalid)
        {
            return null;
        }
        // The normalized name first; some redirectors and file systems only give the name the
        // folder was opened by, which still starts with \\?\UNC\ for a share.
        const uint NameNormalized = 0x0;
        const uint NameOpened = 0x8;
        return GetFinalPathName(handle, NameNormalized) ?? GetFinalPathName(handle, NameOpened);
    }

    [SupportedOSPlatform("windows")]
    private static string? GetFinalPathName(SafeFileHandle handle, uint flags)
    {
        char[] buffer = new char[1024];
        uint length = NativeMethods.GetFinalPathNameByHandleW(
            handle,
            buffer,
            (uint)buffer.Length,
            flags
        );
        if (length == 0)
        {
            return null;
        }
        if (length > buffer.Length)
        {
            buffer = new char[length];
            length = NativeMethods.GetFinalPathNameByHandleW(handle, buffer, length, flags);
            if (length == 0 || length > buffer.Length)
            {
                return null;
            }
        }
        return new string(buffer, 0, (int)length);
    }

    private static class NativeMethods
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(
            string fileName,
            uint desiredAccess,
            uint shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile
        );

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle file,
            [Out] char[] filePath,
            uint filePathLength,
            uint flags
        );
    }

    private static FileStream CreateNew(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return new FileInfo(path).Create(
                FileMode.CreateNew,
                FileSystemRights.Write | FileSystemRights.Synchronize,
                FileShare.None,
                4096,
                FileOptions.None,
                CreateWindowsFileSecurity()
            );
        }

        return new FileStream(
            path,
            new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            }
        );
    }

    [SupportedOSPlatform("windows")]
    private static FileSecurity CreateWindowsFileSecurity()
    {
        FileSecurity security = new();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (SecurityIdentifier sid in GetWindowsOwnerSids())
        {
            security.AddAccessRule(
                new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow)
            );
        }
        return security;
    }

    [SupportedOSPlatform("windows")]
    private static DirectorySecurity CreateWindowsDirectorySecurity()
    {
        DirectorySecurity security = new();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (SecurityIdentifier sid in GetWindowsOwnerSids())
        {
            security.AddAccessRule(
                new FileSystemAccessRule(
                    sid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow
                )
            );
        }
        return security;
    }

    /// <summary>
    /// The current account, plus SYSTEM and Administrators, which can take any file over anyway
    /// and which scheduled renewals run as.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static IReadOnlyList<SecurityIdentifier> GetWindowsOwnerSids()
    {
        List<SecurityIdentifier> sids =
        [
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        ];
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (identity.User is SecurityIdentifier user && !sids.Contains(user))
        {
            sids.Insert(0, user);
        }
        return sids;
    }
}
