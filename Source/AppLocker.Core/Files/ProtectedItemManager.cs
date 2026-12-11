using AppLocker.Core.Authentication;

namespace AppLocker.Core.Files;

public enum ItemState
{
    /// <summary>Added to the list, but never encrypted.</summary>
    NotProtected,

    /// <summary>Only encrypted files exist.</summary>
    Locked,

    /// <summary>At least one readable copy exists next to its encrypted file.</summary>
    Readable,

    Missing,

    /// <summary>The item could not be checked. See Problem.</summary>
    Problem,
}

public sealed record ItemStatus(
    ProtectedItem Item,
    ItemState State,
    int ReadableFiles,
    int EncryptedFiles,
    string? Problem);

/// <summary>
/// The one class the Dashboard talks to. It joins the file and folder services, the database
/// and the unlocked file tracker. Methods do disk work on the calling thread, so the Dashboard
/// should call them from a background task.
/// </summary>
public sealed class ProtectedItemManager(
    IProtectedFileService files,
    IProtectedFolderService folders,
    IProtectedItemStore store,
    UnlockedFileTracker tracker,
    TimeProvider time)
{
    private const string EncryptedExtension = ProtectedFileService.EncryptedExtension;

    private readonly IProtectedFileService _files = files ?? throw new ArgumentNullException(nameof(files));
    private readonly IProtectedFolderService _folders = folders ?? throw new ArgumentNullException(nameof(folders));
    private readonly IProtectedItemStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly UnlockedFileTracker _tracker = tracker ?? throw new ArgumentNullException(nameof(tracker));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));

    private enum Mode
    {
        Protect,
        Unlock,
        Lock,
    }

    /// <summary>Countdowns of the files that are readable right now.</summary>
    public IReadOnlyList<TrackedFileStatus> GetCountdowns() => _tracker.GetStatus();

    public async Task<ProtectedItem> AddAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var isFolder = Directory.Exists(full);

        if (!isFolder && full.EndsWith(EncryptedExtension, StringComparison.OrdinalIgnoreCase) && File.Exists(full))
        {
            // You picked the .alk file of a locked file. The item is the original file name.
            full = full[..^EncryptedExtension.Length];
        }

        if (isFolder)
        {
            _folders.Scan(full); // throws if this folder is refused
        }
        else if (!File.Exists(full) && !File.Exists(full + EncryptedExtension))
        {
            throw new FileNotFoundException("File or folder not found.", full);
        }
        else if (File.Exists(full) && (File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Shortcuts and links are not supported. Use the real file.");
        }

        foreach (var other in await _store.ListItemsAsync(cancellationToken))
        {
            if (other.Path.Equals(full, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (other.IsFolder && IsInside(full, other.Path))
            {
                throw new InvalidOperationException($"This is already covered by the protected folder '{other.Path}'.");
            }

            if (isFolder && IsInside(other.Path, full))
            {
                throw new InvalidOperationException(
                    $"This folder contains '{other.Path}', which is already in the list. Remove that first.");
            }
        }

        return await _store.AddItemAsync(full, isFolder, _time.GetUtcNow(), cancellationToken);
    }

    public async Task<IReadOnlyList<ItemStatus>> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var items = await _store.ListItemsAsync(cancellationToken);
        return items.Select(GetStatus).ToList();
    }

    /// <summary>Forgets an item. Never touches a file. Refused while any file of it is readable.</summary>
    public async Task<bool> RemoveAsync(int itemId, CancellationToken cancellationToken = default)
    {
        var unlocked = await _store.ListUnlockedAsync(cancellationToken);
        if (unlocked.Any(u => u.ItemId == itemId))
        {
            throw new InvalidOperationException("Some files of this item are still readable. Lock the item first.");
        }

        return await _store.RemoveItemAsync(itemId, cancellationToken);
    }

    /// <summary>Creates the encrypted files. Originals are kept and will lock by their countdown.</summary>
    public Task<FolderOperationResult> ProtectAsync(int itemId, VaultSession session, CancellationToken cancellationToken = default) =>
        RunAsync(itemId, Mode.Protect, session, cancellationToken);

    public Task<FolderOperationResult> UnlockAsync(int itemId, VaultSession session, CancellationToken cancellationToken = default) =>
        RunAsync(itemId, Mode.Unlock, session, cancellationToken);

    public Task<FolderOperationResult> LockAsync(int itemId, VaultSession session, CancellationToken cancellationToken = default) =>
        RunAsync(itemId, Mode.Lock, session, cancellationToken);

    /// <summary>Call every few seconds. Locks files whose countdown ended.</summary>
    public async Task<IReadOnlyList<LockOutcome>> TickAsync(VaultSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var outcomes = _tracker.Tick(session);
        await ForgetLockedAsync(outcomes, cancellationToken);
        return outcomes;
    }

    /// <summary>
    /// For Win+L, Lock app, exit and shutdown. Locks every watched file, then looks through your items
    /// for any other readable copy. Call this BEFORE locking the vault session, because the key is needed.
    /// </summary>
    public async Task<FolderOperationResult> LockEverythingAsync(VaultSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var outcomes = _tracker.LockAll(session);
        await ForgetLockedAsync(outcomes, cancellationToken);

        var results = outcomes.Select(ToResult).ToList();
        var warnings = new List<string>();
        var attempted = new HashSet<string>(outcomes.Select(o => o.PlainPath), StringComparer.OrdinalIgnoreCase);

        if (session.IsUnlocked)
        {
            await SweepAsync(session, attempted, results, warnings, cancellationToken);
        }

        return new FolderOperationResult(results, warnings);
    }

    /// <summary>Call once right after a successful login. Locks anything a crash or restart left readable.</summary>
    public async Task<FolderOperationResult> RecoverAsync(VaultSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        RequireUnlocked(session);

        var results = new List<FileOperationResult>();
        var warnings = new List<string>();
        var attempted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Step 1: files the database says were left unlocked.
        foreach (var record in await _store.ListUnlockedAsync(cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!File.Exists(record.PlainPath))
            {
                await _store.MarkLockedAsync(record.PlainPath, cancellationToken); // already gone, only clean the record
                continue;
            }

            attempted.Add(record.PlainPath);
            var result = RunFile(Mode.Lock, record.PlainPath, session, cancellationToken);
            await ApplyAsync(record.ItemId, Mode.Lock, [result], cancellationToken);
            results.Add(result);
        }

        // Step 2: readable copies the database does not know about, for example after a crash
        // between decrypting a file and saving its record.
        await SweepAsync(session, attempted, results, warnings, cancellationToken);

        return new FolderOperationResult(results, warnings);
    }

    private async Task<FolderOperationResult> RunAsync(int itemId, Mode mode, VaultSession session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);

        var item = await GetItemAsync(itemId, cancellationToken);
        RequireUnlocked(session);

        var result = RunItem(item, mode, session, cancellationToken);
        await ApplyAsync(item.Id, mode, result.Files, cancellationToken);
        return result;
    }

    private FolderOperationResult RunItem(ProtectedItem item, Mode mode, VaultSession session, CancellationToken cancellationToken)
    {
        if (item.IsFolder)
        {
            return mode switch
            {
                Mode.Protect => _folders.ProtectFolder(item.Path, session, cancellationToken),
                Mode.Unlock => _folders.UnlockFolder(item.Path, session, cancellationToken),
                _ => _folders.LockFolder(item.Path, session, cancellationToken),
            };
        }

        return new FolderOperationResult([RunFile(mode, item.Path, session, cancellationToken)], []);
    }

    // Runs one single file operation. Results follow the same rules as the folder service:
    // Protect and Lock report the readable path, Unlock reports the .alk path and the readable OutputPath.
    private FileOperationResult RunFile(Mode mode, string plainPath, VaultSession session, CancellationToken cancellationToken)
    {
        var encryptedPath = plainPath + EncryptedExtension;
        var subject = mode == Mode.Unlock ? encryptedPath : plainPath;

        try
        {
            switch (mode)
            {
                case Mode.Protect:
                    if (File.Exists(encryptedPath))
                    {
                        return new FileOperationResult(subject, FileOperationStatus.Skipped, "Already protected.");
                    }

                    return new FileOperationResult(
                        subject, FileOperationStatus.Done, null, _files.Protect(plainPath, session, cancellationToken));

                case Mode.Unlock:
                    if (File.Exists(plainPath))
                    {
                        return new FileOperationResult(subject, FileOperationStatus.Skipped, "A readable copy already exists.");
                    }

                    return new FileOperationResult(
                        subject, FileOperationStatus.Done, null, _files.Unlock(encryptedPath, session, cancellationToken));

                default:
                    _files.Lock(plainPath, session, cancellationToken);
                    return new FileOperationResult(subject, FileOperationStatus.Done, null, encryptedPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException
                                       or ArgumentException or InvalidOperationException)
        {
            return new FileOperationResult(subject, FileOperationStatus.Failed, ex.Message);
        }
    }

    // Keeps the database and the tracker in step with what really happened on disk.
    private async Task ApplyAsync(int itemId, Mode mode, IEnumerable<FileOperationResult> results, CancellationToken cancellationToken)
    {
        foreach (var result in results)
        {
            if (mode == Mode.Lock)
            {
                if (result.Status == FileOperationStatus.Done)
                {
                    await _store.MarkLockedAsync(result.Path, cancellationToken);
                    _tracker.Untrack(result.Path);
                }
                else if (result.Status == FileOperationStatus.Failed && File.Exists(result.Path))
                {
                    // Still readable. Keep it on the list and try again later.
                    await KeepWatchingAsync(itemId, result.Path, cancellationToken);
                }

                continue;
            }

            if (result.Status == FileOperationStatus.Failed)
            {
                continue;
            }

            var plainPath = mode == Mode.Protect ? result.Path : result.OutputPath ?? ReadablePathOf(result.Path);
            if (File.Exists(plainPath))
            {
                await KeepWatchingAsync(itemId, plainPath, cancellationToken);
            }
        }
    }

    private async Task KeepWatchingAsync(int itemId, string plainPath, CancellationToken cancellationToken)
    {
        await _store.MarkUnlockedAsync(new UnlockedFileRecord(plainPath, itemId, _time.GetUtcNow()), cancellationToken);
        _tracker.Track(plainPath);
    }

    private async Task ForgetLockedAsync(IEnumerable<LockOutcome> outcomes, CancellationToken cancellationToken)
    {
        foreach (var outcome in outcomes.Where(o => o.Status is LockStatus.Locked or LockStatus.FileMissing))
        {
            await _store.MarkLockedAsync(outcome.PlainPath, cancellationToken);
        }
    }

    // Looks through your items for readable copies and locks them.
    // Only items that already have encrypted files are touched. An item you never protected is left alone.
    private async Task SweepAsync(
        VaultSession session,
        HashSet<string> attempted,
        List<FileOperationResult> results,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        foreach (var item in await _store.ListItemsAsync(cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();

            var found = new List<FileOperationResult>();

            try
            {
                if (item.IsFolder)
                {
                    if (!Directory.Exists(item.Path))
                    {
                        continue;
                    }

                    var scan = _folders.Scan(item.Path);
                    if (scan.EncryptedFiles == 0 || scan.PlainFiles == 0)
                    {
                        continue;
                    }

                    var run = _folders.LockFolder(item.Path, session, cancellationToken);
                    found.AddRange(run.Files);
                    warnings.AddRange(run.Warnings);
                }
                else if (File.Exists(item.Path) && File.Exists(item.Path + EncryptedExtension))
                {
                    if (attempted.Contains(Path.GetFullPath(item.Path)))
                    {
                        continue;
                    }

                    found.Add(RunFile(Mode.Lock, item.Path, session, cancellationToken));
                }
            }
            catch (InvalidOperationException ex)
            {
                warnings.Add($"Stopped early: {ex.Message}");
                return;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                warnings.Add($"Could not check '{item.Path}': {ex.Message}");
                continue;
            }

            await ApplyAsync(item.Id, Mode.Lock, found, cancellationToken);
            results.AddRange(found.Where(f => !attempted.Contains(f.Path)));
        }
    }

    private ItemStatus GetStatus(ProtectedItem item)
    {
        if (!item.IsFolder)
        {
            var plain = File.Exists(item.Path);
            var encrypted = File.Exists(item.Path + EncryptedExtension);

            var state = (plain, encrypted) switch
            {
                (true, true) => ItemState.Readable,
                (false, true) => ItemState.Locked,
                (true, false) => ItemState.NotProtected,
                _ => ItemState.Missing,
            };

            return new ItemStatus(item, state, plain ? 1 : 0, encrypted ? 1 : 0, null);
        }

        if (!Directory.Exists(item.Path))
        {
            return new ItemStatus(item, ItemState.Missing, 0, 0, null);
        }

        try
        {
            var scan = _folders.Scan(item.Path);

            var state = scan.EncryptedFiles == 0 ? ItemState.NotProtected
                : scan.PlainFiles == 0 ? ItemState.Locked
                : ItemState.Readable;

            return new ItemStatus(item, state, scan.PlainFiles, scan.EncryptedFiles, null);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return new ItemStatus(item, ItemState.Problem, 0, 0, ex.Message);
        }
    }

    private async Task<ProtectedItem> GetItemAsync(int itemId, CancellationToken cancellationToken)
    {
        var items = await _store.ListItemsAsync(cancellationToken);

        return items.FirstOrDefault(i => i.Id == itemId)
            ?? throw new KeyNotFoundException($"No protected item with id {itemId}.");
    }

    private static void RequireUnlocked(VaultSession session)
    {
        if (!session.IsUnlocked)
        {
            throw new InvalidOperationException("The vault is locked.");
        }
    }

    private static FileOperationResult ToResult(LockOutcome outcome) => outcome.Status switch
    {
        LockStatus.Locked => new FileOperationResult(
            outcome.PlainPath, FileOperationStatus.Done, null, outcome.PlainPath + EncryptedExtension),
        LockStatus.FileMissing => new FileOperationResult(outcome.PlainPath, FileOperationStatus.Skipped, outcome.Message),
        _ => new FileOperationResult(outcome.PlainPath, FileOperationStatus.Failed, outcome.Message),
    };

    private static string ReadablePathOf(string encryptedPath) => encryptedPath[..^EncryptedExtension.Length];

    private static bool IsInside(string path, string parent) =>
        path.StartsWith(parent + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
}