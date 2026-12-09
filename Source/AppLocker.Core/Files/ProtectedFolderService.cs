using AppLocker.Core.Authentication;

namespace AppLocker.Core.Files;

public sealed class ProtectedFolderService(IProtectedFileService files, FolderSafety safety) : IProtectedFolderService
{
    private readonly IProtectedFileService _files = files ?? throw new ArgumentNullException(nameof(files));
    private readonly FolderSafety _safety = safety ?? throw new ArgumentNullException(nameof(safety));

    private enum Mode
    {
        Protect,
        Unlock,
        Lock,
    }

    private enum Kind
    {
        Plain,
        Encrypted,
        Ignored,
    }

    public FolderScan Scan(string folderPath)
    {
        var root = _safety.EnsureAllowed(folderPath);
        var contents = Walk(root, CancellationToken.None);

        long bytes = 0;
        foreach (var path in contents.Plain)
        {
            try
            {
                bytes += new FileInfo(path).Length;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                contents.Warnings.Add($"Could not read the size of: {path}");
            }
        }

        return new FolderScan(contents.Plain.Count, contents.Encrypted.Count, contents.Ignored, bytes, contents.Warnings);
    }

    public FolderOperationResult ProtectFolder(string folderPath, VaultSession session, CancellationToken cancellationToken = default) =>
        Process(folderPath, session, Mode.Protect, cancellationToken);

    public FolderOperationResult UnlockFolder(string folderPath, VaultSession session, CancellationToken cancellationToken = default) =>
        Process(folderPath, session, Mode.Unlock, cancellationToken);

    public FolderOperationResult LockFolder(string folderPath, VaultSession session, CancellationToken cancellationToken = default) =>
        Process(folderPath, session, Mode.Lock, cancellationToken);

    private FolderOperationResult Process(string folderPath, VaultSession session, Mode mode, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);

        var root = _safety.EnsureAllowed(folderPath);

        if (!session.IsUnlocked)
        {
            throw new InvalidOperationException("The vault is locked.");
        }

        var contents = Walk(root, cancellationToken);
        var paths = mode == Mode.Unlock ? contents.Encrypted : contents.Plain;
        var results = new List<FileOperationResult>();

        foreach (var path in paths)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var skipReason = GetSkipReason(mode, path);
            if (skipReason is not null)
            {
                results.Add(new FileOperationResult(path, FileOperationStatus.Skipped, skipReason));
                continue;
            }

            try
            {
                string output;

                switch (mode)
                {
                    case Mode.Protect:
                        output = _files.Protect(path, session, cancellationToken);
                        break;
                    case Mode.Unlock:
                        output = _files.Unlock(path, session, cancellationToken);
                        break;
                    default:
                        _files.Lock(path, session, cancellationToken);
                        output = path + ProtectedFileService.EncryptedExtension;
                        break;
                }

                results.Add(new FileOperationResult(path, FileOperationStatus.Done, null, output));
            }
            catch (InvalidOperationException ex)
            {
                // The vault locked itself in the middle of the run. Stop, do not keep failing.
                results.Add(new FileOperationResult(path, FileOperationStatus.Failed, ex.Message));
                contents.Warnings.Add("Stopped early because the vault was locked. The remaining files were not touched.");
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException)
            {
                results.Add(new FileOperationResult(path, FileOperationStatus.Failed, ex.Message));
            }
        }

        return new FolderOperationResult(results, contents.Warnings);
    }

    private static string? GetSkipReason(Mode mode, string path) => mode switch
    {
        Mode.Protect when File.Exists(path + ProtectedFileService.EncryptedExtension) => "Already protected.",
        Mode.Unlock when File.Exists(ReadablePathOf(path)) => "A readable copy already exists.",
        _ => null,
    };

    private static string ReadablePathOf(string encryptedPath) =>
        encryptedPath[..^ProtectedFileService.EncryptedExtension.Length];

    private static Kind Classify(string path)
    {
        var name = Path.GetFileName(path);

        if (name.EndsWith(ProtectedFileService.TempExtension, StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(ProtectedFileService.EncryptedExtension + ProtectedFileService.BackupExtension, StringComparison.OrdinalIgnoreCase))
        {
            return Kind.Ignored;
        }

        return name.EndsWith(ProtectedFileService.EncryptedExtension, StringComparison.OrdinalIgnoreCase)
            ? Kind.Encrypted
            : Kind.Plain;
    }

    private sealed class Contents
    {
        public List<string> Plain { get; } = [];
        public List<string> Encrypted { get; } = [];
        public List<string> Warnings { get; } = [];
        public int Ignored { get; set; }
    }

    // Lists every file below the root. Links are never followed.
    private static Contents Walk(string root, CancellationToken cancellationToken)
    {
        var contents = new Contents();
        var pending = new Stack<string>();
        pending.Push(root);

        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var directory = pending.Pop();

            string[] entries;
            try
            {
                entries = Directory.GetFileSystemEntries(directory);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                contents.Warnings.Add($"Could not read folder, its files were not touched: {directory}");
                continue;
            }

            foreach (var entry in entries)
            {
                FileAttributes attributes;
                try
                {
                    attributes = File.GetAttributes(entry);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    contents.Warnings.Add($"Could not read, skipped: {entry}");
                    continue;
                }

                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    contents.Warnings.Add($"Skipped a shortcut or link: {entry}");
                    continue;
                }

                if ((attributes & FileAttributes.Directory) != 0)
                {
                    pending.Push(entry);
                    continue;
                }

                switch (Classify(entry))
                {
                    case Kind.Plain:
                        contents.Plain.Add(entry);
                        break;
                    case Kind.Encrypted:
                        contents.Encrypted.Add(entry);
                        break;
                    default:
                        contents.Ignored++;
                        break;
                }
            }
        }

        contents.Plain.Sort(StringComparer.OrdinalIgnoreCase);
        contents.Encrypted.Sort(StringComparer.OrdinalIgnoreCase);
        return contents;
    }
}