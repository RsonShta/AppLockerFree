namespace AppLocker.Core.Files;

/// <summary>A file or folder you chose to protect.</summary>
public sealed record ProtectedItem(int Id, string Path, bool IsFolder, DateTimeOffset AddedUtc);

/// <summary>A readable file that is unlocked right now. Used to lock leftovers after a crash.</summary>
public sealed record UnlockedFileRecord(string PlainPath, int ItemId, DateTimeOffset UnlockedUtc);

/// <summary>
/// Remembers what is protected and what is currently unlocked. Holds paths only:
/// no file content and no keys. Paths are compared ignoring upper and lower case.
/// </summary>
public interface IProtectedItemStore
{
    Task<IReadOnlyList<ProtectedItem>> ListItemsAsync(CancellationToken cancellationToken = default);

    /// <summary>Adds an item. If the path is already there, returns the existing item.</summary>
    Task<ProtectedItem> AddItemAsync(string path, bool isFolder, DateTimeOffset addedUtc, CancellationToken cancellationToken = default);

    /// <summary>Forgets an item and its unlocked records. Never touches any file. False if it was not found.</summary>
    Task<bool> RemoveItemAsync(int itemId, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<UnlockedFileRecord>> ListUnlockedAsync(CancellationToken cancellationToken = default);

    /// <summary>Records that a file is unlocked. The item must exist. Calling it again updates the record.</summary>
    Task MarkUnlockedAsync(UnlockedFileRecord record, CancellationToken cancellationToken = default);

    /// <summary>Records that a file is locked again. Does nothing if it was not recorded.</summary>
    Task MarkLockedAsync(string plainPath, CancellationToken cancellationToken = default);
}