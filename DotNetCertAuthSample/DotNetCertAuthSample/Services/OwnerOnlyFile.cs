using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace DotNetCertAuthSample.Services;

/// <summary>
/// Writes files that hold a private key or the password protecting one. A file this creates is
/// readable by its owner only from the moment it exists: on Unix with mode 0600, on Windows with
/// a protected ACL for the current account, SYSTEM and Administrators. Setting permissions after
/// writing would leave a window in which another local user can open the file and keep the
/// handle, and a new file in an existing folder would otherwise inherit that folder's
/// permissions (C:\ grants every user read access).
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
        if (newFilePath == null)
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
    /// Creates the folder, and any missing parent, readable by its owner only. A folder that
    /// already exists is left as it is: it may be shared on purpose, and the files written into
    /// it protect themselves.
    /// </summary>
    public static void CreateDirectory(string path)
    {
        if (Directory.Exists(path))
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            new DirectoryInfo(path).Create(CreateWindowsDirectorySecurity());
        }
        else
        {
            // Directory.CreateDirectory applies the mode to the last folder only, so each
            // missing level is created on its own, outermost first.
            Stack<string> missing = new();
            for (
                string? level = Path.GetFullPath(path);
                !string.IsNullOrEmpty(level) && !Directory.Exists(level);
                level = Path.GetDirectoryName(level)
            )
            {
                missing.Push(level);
            }
            foreach (string level in missing)
            {
                Directory.CreateDirectory(
                    level,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                );
            }
        }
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
