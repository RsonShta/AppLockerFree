using AppLocker.Core.Authentication;

namespace AppLocker.Core.Files;

public enum FileOperationStatus
{
    Done,
    Skipped,
    Failed,
}

/// <param name="Path">The file that was looked at.</param>
/// <param name="OutputPath">Protect and Lock: the .alk file. Unlock: the readable file.</param>
public sealed record FileOperationResult(
    string Path,
    FileOperationStatus Status,
    string? Message,
    string? OutputPath = null);

/// <param name="IgnoredFiles">Backup (.alk.bak) and temporary (.alktmp) files. They are never touched.</param>
public sealed record FolderScan(
    int PlainFiles,
    int EncryptedFiles,
    int IgnoredFiles,
    long PlainBytes,
    IReadOnlyList<string> Warnings);

/// <summary>Check Warnings too: they list links and folders that were skipped.</summary>
public sealed record FolderOperationResult(
    IReadOnlyList<FileOperationResult> Files,
    IReadOnlyList<string> Warnings)
{
    public int Done => Files.Count(f => f.Status == FileOperationStatus.Done);

    public int Skipped => Files.Count(f => f.Status == FileOperationStatus.Skipped);

    public int Failed => Files.Count(f => f.Status == FileOperationStatus.Failed);

    public bool Succeeded => Failed == 0;
}

/// <summary>
/// Runs the single file workflow on every file in a folder, one file at a time.
/// A failed file never stops the others. Throws only when the folder is refused
/// or the vault is locked.
/// </summary>
public interface IProtectedFolderService
{
    FolderScan Scan(string folderPath);

    /// <summary>Creates a .alk for every readable file. Originals are kept.</summary>
    FolderOperationResult ProtectFolder(string folderPath, VaultSession session, CancellationToken cancellationToken = default);

    /// <summary>Decrypts every .alk that has no readable copy yet.</summary>
    FolderOperationResult UnlockFolder(string folderPath, VaultSession session, CancellationToken cancellationToken = default);

    /// <summary>Re-encrypts every readable file and deletes the readable copies. New files get protected too.</summary>
    FolderOperationResult LockFolder(string folderPath, VaultSession session, CancellationToken cancellationToken = default);
}