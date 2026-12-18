using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace DotNetCertAuthSample.Services;

/// <summary>
/// Writes files that hold a private key or the password protecting one. Such a file is created
/// readable by its owner only from the moment it exists: on Unix with mode 0600, on Windows with
/// a protected ACL for the current account, SYSTEM and Administrators. Setting permissions after
/// writing would leave a window in which another local user can open the file and keep the
/// handle, and a file created in an existing folder would otherwise inherit that folder's
/// permissions (C:\ grants every user read access). The content goes to a temporary file in the
/// same folder that is then moved over the target, so an existing file is replaced as a whole
/// and keeps no permissions of its own.
/// </summary>
public static class OwnerOnlyFile
{
    public static void WriteAllText(string path, string content)
    {
        WriteAllBytes(path, new UTF8Encoding(false).GetBytes(content));
    }

    public static void WriteAllBytes(string path, byte[] content)
    {
        string fullPath = Path.GetFullPath(path);
        string directory =
            Path.GetDirectoryName(fullPath)
            ?? throw new ArgumentException($"'{path}' does not name a file.", nameof(path));
        string temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp"
        );
        try
        {
            using (FileStream stream = CreateNew(temporaryPath))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporaryPath, fullPath, overwrite: true);
        }
        catch
        {
            try
            {
                File.Delete(temporaryPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The original failure is the one worth reporting.
            }
            throw;
        }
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
            Directory.CreateDirectory(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            );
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
