namespace AppLocker.Core.Files;

/// <summary>
/// Decides which folders may be protected. Protecting the wrong folder (a whole drive,
/// Windows, or AppLocker's own files) could break the computer or lock you out.
/// </summary>
public sealed class FolderSafety
{
    private readonly string[] _blockedTrees;
    private readonly string[] _protectedPaths;

    /// <param name="blockedTrees">These folders and everything inside them are refused.</param>
    /// <param name="protectedPaths">A folder that is, is inside, or contains one of these is refused.</param>
    public FolderSafety(IEnumerable<string> blockedTrees, IEnumerable<string> protectedPaths)
    {
        ArgumentNullException.ThrowIfNull(blockedTrees);
        ArgumentNullException.ThrowIfNull(protectedPaths);

        _blockedTrees = Normalize(blockedTrees);
        _protectedPaths = Normalize(protectedPaths);
    }

    public static FolderSafety CreateDefault() => new(
        [
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        ],
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AppLocker"),
            AppContext.BaseDirectory,
        ]);

    /// <summary>Returns the full path of the folder, or throws if it must not be protected.</summary>
    public string EnsureAllowed(string folderPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folderPath);

        var full = Path.GetFullPath(folderPath);

        if (string.Equals(Path.GetPathRoot(full), full, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("A whole drive cannot be protected. Pick a smaller folder.", nameof(folderPath));
        }

        full = Path.TrimEndingDirectorySeparator(full);

        if (!Directory.Exists(full))
        {
            throw new DirectoryNotFoundException($"Folder not found: {full}");
        }

        if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Shortcuts and links are not supported. Use the real folder.");
        }

        foreach (var tree in _blockedTrees)
        {
            if (IsSameOrInside(full, tree))
            {
                throw new ArgumentException(
                    "This folder belongs to Windows or installed programs and cannot be protected.", nameof(folderPath));
            }
        }

        foreach (var path in _protectedPaths)
        {
            if (IsSameOrInside(full, path) || IsSameOrInside(path, full))
            {
                throw new ArgumentException(
                    "This folder is, or contains, AppLocker's own files and cannot be protected.", nameof(folderPath));
            }
        }

        return full;
    }

    private static string[] Normalize(IEnumerable<string> paths) =>
        paths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)))
            .ToArray();

    private static bool IsSameOrInside(string path, string parent) =>
        path.Equals(parent, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(parent + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
}