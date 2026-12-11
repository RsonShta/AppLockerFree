using System.Security.Cryptography;
using AppLocker.Core.Authentication;
using AppLocker.Core.Cryptography;
using AppLocker.Core.Files;
using Xunit;

namespace AppLocker.Core.Tests.Files;

// A simple in memory list, so these tests need no database.
internal sealed class FakeItemStore : IProtectedItemStore
{
    private readonly List<ProtectedItem> _items = [];
    private readonly Dictionary<string, UnlockedFileRecord> _unlocked = new(StringComparer.OrdinalIgnoreCase);
    private int _nextId = 1;

    public Task<IReadOnlyList<ProtectedItem>> ListItemsAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<ProtectedItem>>(
            _items.OrderBy(i => i.Path, StringComparer.OrdinalIgnoreCase).ToList());

    public Task<ProtectedItem> AddItemAsync(
        string path, bool isFolder, DateTimeOffset addedUtc, CancellationToken cancellationToken = default)
    {
        var existing = _items.FirstOrDefault(i => string.Equals(i.Path, path, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            return Task.FromResult(existing);
        }

        var item = new ProtectedItem(_nextId++, path, isFolder, addedUtc);
        _items.Add(item);
        return Task.FromResult(item);
    }

    public Task<bool> RemoveItemAsync(int itemId, CancellationToken cancellationToken = default)
    {
        foreach (var key in _unlocked.Where(u => u.Value.ItemId == itemId).Select(u => u.Key).ToList())
        {
            _unlocked.Remove(key);
        }

        return Task.FromResult(_items.RemoveAll(i => i.Id == itemId) > 0);
    }

    public Task<IReadOnlyList<UnlockedFileRecord>> ListUnlockedAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<UnlockedFileRecord>>(
            _unlocked.Values.OrderBy(u => u.PlainPath, StringComparer.OrdinalIgnoreCase).ToList());

    public Task MarkUnlockedAsync(UnlockedFileRecord record, CancellationToken cancellationToken = default)
    {
        _unlocked[record.PlainPath] = record;
        return Task.CompletedTask;
    }

    public Task MarkLockedAsync(string plainPath, CancellationToken cancellationToken = default)
    {
        _unlocked.Remove(plainPath);
        return Task.CompletedTask;
    }

    // Pretends the app crashed before it could save the unlocked records.
    public void ClearUnlocked() => _unlocked.Clear();
}

public sealed class ProtectedItemManagerTests : IDisposable
{
    // Every test works in its own temp folder. Your real files are never touched.
    private readonly string _root = Path.Combine(Path.GetTempPath(), "AppLockerManagerTests-" + Guid.NewGuid().ToString("N"));
    private readonly StepClock _clock = new();
    private readonly FakeMonitor _monitor;
    private readonly FakeItemStore _store = new();
    private readonly ProtectedFileService _files = new(new FileEncryptionService());
    private readonly VaultSession _session;
    private readonly ProtectedItemManager _manager;
    private readonly UnlockedFileTracker _tracker;

    public ProtectedItemManagerTests()
    {
        Directory.CreateDirectory(_root);

        // No window is ever open, so a readable file locks 2 minutes after it was tracked.
        _monitor = new FakeMonitor(_clock) { IsOpen = false };
        _session = new VaultSession(RandomNumberGenerator.GetBytes(32), _clock, TimeSpan.FromMinutes(30));
        (_manager, _tracker) = Build(new FolderSafety([], []));
    }

    public void Dispose()
    {
        _session.Dispose();

        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    // Builds a manager with its own empty tracker, like a freshly started app. The store is shared.
    private (ProtectedItemManager Manager, UnlockedFileTracker Tracker) Build(FolderSafety safety)
    {
        var tracker = new UnlockedFileTracker(_files, _monitor, _clock, new UnlockedFileTrackerOptions());
        var manager = new ProtectedItemManager(_files, new ProtectedFolderService(_files, safety), _store, tracker, _clock);
        return (manager, tracker);
    }

    private string Docs => Path.Combine(_root, "docs");

    private string Write(string relativePath, string text)
    {
        var path = Path.Combine(_root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    [Fact]
    public async Task Add_File_RecordsIt()
    {
        var file = Write("a.txt", "hello");

        var item = await _manager.AddAsync(file);

        Assert.False(item.IsFolder);
        Assert.Equal(Path.GetFullPath(file), item.Path);
        Assert.Single(await _store.ListItemsAsync());
    }

    [Fact]
    public async Task Add_EncryptedPathOfALockedFile_UsesTheOriginalName()
    {
        var encrypted = Write("secret.txt.alk", "only here for the name");

        var item = await _manager.AddAsync(encrypted);

        Assert.False(item.IsFolder);
        Assert.Equal(Path.GetFullPath(Path.Combine(_root, "secret.txt")), item.Path);
    }

    [Fact]
    public async Task Add_Folder_RecordsIt()
    {
        Write(@"docs\a.txt", "x");

        var item = await _manager.AddAsync(Docs);

        Assert.True(item.IsFolder);
        Assert.Equal(Path.GetFullPath(Docs), item.Path);
    }

    [Fact]
    public async Task Add_AFolderTheSafetyRulesRefuse_Throws()
    {
        Write(@"docs\a.txt", "x");
        var (strict, _) = Build(new FolderSafety([], [Docs]));

        await Assert.ThrowsAsync<ArgumentException>(() => strict.AddAsync(Docs));

        Assert.Empty(await _store.ListItemsAsync());
    }

    [Fact]
    public async Task Add_MissingPath_Throws()
    {
        await Assert.ThrowsAsync<FileNotFoundException>(() => _manager.AddAsync(Path.Combine(_root, "nope.txt")));
    }

    [Fact]
    public async Task Add_OverlappingItems_AreRefused()
    {
        Write(@"docs\a.txt", "a");
        Write(@"other\f.txt", "f");

        await _manager.AddAsync(Docs);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _manager.AddAsync(Path.Combine(_root, @"docs\a.txt"))); // inside a protected folder

        await _manager.AddAsync(Path.Combine(_root, @"other\f.txt"));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _manager.AddAsync(Path.Combine(_root, "other"))); // contains a listed item

        Assert.Equal(2, (await _store.ListItemsAsync()).Count);
    }

    [Fact]
    public async Task Protect_File_KeepsTheOriginal_RecordsItAndStartsTheCountdown()
    {
        var file = Write("a.txt", "hello");
        var item = await _manager.AddAsync(file);

        var result = await _manager.ProtectAsync(item.Id, _session);

        Assert.Equal(1, result.Done);
        Assert.True(File.Exists(file));
        Assert.True(File.Exists(file + ".alk"));
        var record = Assert.Single(await _store.ListUnlockedAsync());
        Assert.Equal(item.Id, record.ItemId);
        Assert.Single(_manager.GetCountdowns());
    }

    [Fact]
    public async Task Tick_LocksTheFileAfterTheCountdown_AndForgetsIt()
    {
        var file = Write("a.txt", "hello");
        var item = await _manager.AddAsync(file);
        await _manager.ProtectAsync(item.Id, _session);

        Assert.Empty(await _manager.TickAsync(_session)); // nothing is due yet

        _clock.Advance(TimeSpan.FromMinutes(3));
        var outcome = Assert.Single(await _manager.TickAsync(_session));

        Assert.Equal(LockStatus.Locked, outcome.Status);
        Assert.False(File.Exists(file));
        Assert.True(File.Exists(file + ".alk"));
        Assert.Empty(await _store.ListUnlockedAsync());
        Assert.Empty(_manager.GetCountdowns());
    }

    [Fact]
    public async Task Unlock_File_RestoresItAndStartsWatchingIt()
    {
        var file = Write("a.txt", "hello");
        var item = await _manager.AddAsync(file);
        await _manager.ProtectAsync(item.Id, _session);
        await _manager.LockAsync(item.Id, _session);
        Assert.False(File.Exists(file));

        var result = await _manager.UnlockAsync(item.Id, _session);

        Assert.Equal(1, result.Done);
        Assert.Equal("hello", File.ReadAllText(file));
        Assert.Single(await _store.ListUnlockedAsync());
        Assert.Single(_manager.GetCountdowns());
    }

    [Fact]
    public async Task Folder_Lock_RemovesReadableCopies_AndClearsTheRecords()
    {
        var a = Write(@"docs\a.txt", "aaa");
        var b = Write(@"docs\sub\b.txt", "bbb");
        var item = await _manager.AddAsync(Docs);

        var protect = await _manager.ProtectAsync(item.Id, _session);
        Assert.Equal(2, protect.Done);
        Assert.Equal(2, (await _store.ListUnlockedAsync()).Count);
        Assert.Equal(2, _manager.GetCountdowns().Count);

        var locked = await _manager.LockAsync(item.Id, _session);

        Assert.Equal(2, locked.Done);
        Assert.False(File.Exists(a));
        Assert.False(File.Exists(b));
        Assert.True(File.Exists(a + ".alk"));
        Assert.Empty(await _store.ListUnlockedAsync());
        Assert.Empty(_manager.GetCountdowns());
    }

    [Fact]
    public async Task Folder_Unlock_WatchesEveryRestoredFile()
    {
        Write(@"docs\a.txt", "aaa");
        Write(@"docs\sub\b.txt", "bbb");
        var item = await _manager.AddAsync(Docs);
        await _manager.ProtectAsync(item.Id, _session);
        await _manager.LockAsync(item.Id, _session);

        var result = await _manager.UnlockAsync(item.Id, _session);

        Assert.Equal(2, result.Done);
        Assert.Equal(2, (await _store.ListUnlockedAsync()).Count);
        Assert.Equal(2, _manager.GetCountdowns().Count);
    }

    [Fact]
    public async Task Remove_IsRefusedWhileFilesAreReadable_ThenAllowed_AndKeepsTheEncryptedFiles()
    {
        var file = Write("a.txt", "hello");
        var item = await _manager.AddAsync(file);
        await _manager.ProtectAsync(item.Id, _session);

        await Assert.ThrowsAsync<InvalidOperationException>(() => _manager.RemoveAsync(item.Id));

        await _manager.LockAsync(item.Id, _session);
        Assert.True(await _manager.RemoveAsync(item.Id));

        Assert.Empty(await _store.ListItemsAsync());
        Assert.True(File.Exists(file + ".alk"));
    }

    [Fact]
    public async Task LockEverything_LocksWatchedFiles_AndSweepsNewReadableFiles()
    {
        var single = Write("one.txt", "1");
        var inFolder = Write(@"docs\a.txt", "a");
        var first = await _manager.AddAsync(single);
        var second = await _manager.AddAsync(Docs);
        await _manager.ProtectAsync(first.Id, _session);
        await _manager.ProtectAsync(second.Id, _session);
        var added = Write(@"docs\new.txt", "fresh"); // dropped into the folder after it was protected

        var report = await _manager.LockEverythingAsync(_session);

        Assert.Equal(3, report.Done);
        Assert.True(report.Succeeded);
        Assert.False(File.Exists(single));
        Assert.False(File.Exists(inFolder));
        Assert.False(File.Exists(added));
        Assert.True(File.Exists(added + ".alk"));
        Assert.Empty(await _store.ListUnlockedAsync());
        Assert.Empty(_manager.GetCountdowns());
    }

    [Fact]
    public async Task BusyFile_IsReported_StaysReadableAndWatched_AndLocksLater()
    {
        var file = Write("busy.txt", "x");
        var item = await _manager.AddAsync(file);
        await _manager.ProtectAsync(item.Id, _session);
        FolderOperationResult report;

        using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            report = await _manager.LockEverythingAsync(_session);
        }

        var failed = Assert.Single(report.Files); // reported once, not twice
        Assert.Equal(FileOperationStatus.Failed, failed.Status);
        Assert.True(File.Exists(file));
        Assert.Single(_manager.GetCountdowns());
        Assert.Single(await _store.ListUnlockedAsync());

        _clock.Advance(TimeSpan.FromMinutes(3));
        var outcome = Assert.Single(await _manager.TickAsync(_session));

        Assert.Equal(LockStatus.Locked, outcome.Status);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public async Task Recover_LocksLeftoversAfterACrash()
    {
        var a = Write(@"docs\a.txt", "aaa");
        var b = Write(@"docs\b.txt", "bbb");
        var item = await _manager.AddAsync(Docs);
        await _manager.ProtectAsync(item.Id, _session);

        // The app crashed. A new start has a new, empty tracker. The database survives.
        var (restarted, tracker) = Build(new FolderSafety([], []));
        var report = await restarted.RecoverAsync(_session);

        Assert.Equal(2, report.Done);
        Assert.False(File.Exists(a));
        Assert.False(File.Exists(b));
        Assert.Empty(await _store.ListUnlockedAsync());
        Assert.Empty(tracker.GetStatus());
    }

    [Fact]
    public async Task Recover_FindsReadableCopies_EvenWhenTheRecordsAreMissing()
    {
        var a = Write(@"docs\a.txt", "aaa");
        var b = Write(@"docs\b.txt", "bbb");
        var item = await _manager.AddAsync(Docs);
        await _manager.ProtectAsync(item.Id, _session);
        _store.ClearUnlocked(); // crash before the records were saved

        var (restarted, _) = Build(new FolderSafety([], []));
        var report = await restarted.RecoverAsync(_session);

        Assert.Equal(2, report.Done);
        Assert.False(File.Exists(a));
        Assert.False(File.Exists(b));
    }

    [Fact]
    public async Task Recover_DropsRecordsForFilesThatAreGone()
    {
        var file = Write("a.txt", "x");
        var item = await _manager.AddAsync(file);
        await _store.MarkUnlockedAsync(new UnlockedFileRecord(Path.Combine(_root, "ghost.txt"), item.Id, _clock.GetUtcNow()));

        var report = await _manager.RecoverAsync(_session);

        Assert.Empty(report.Files);
        Assert.Empty(await _store.ListUnlockedAsync());
    }

    [Fact]
    public async Task Recover_NeverTouchesItemsYouDidNotProtect()
    {
        var file = Write("a.txt", "aaa");
        var inFolder = Write(@"docs\b.txt", "bbb");
        await _manager.AddAsync(file);
        await _manager.AddAsync(Docs);

        var report = await _manager.RecoverAsync(_session);

        Assert.Empty(report.Files);
        Assert.True(File.Exists(file));
        Assert.False(File.Exists(file + ".alk"));
        Assert.True(File.Exists(inFolder));
        Assert.False(File.Exists(inFolder + ".alk"));
    }

    [Fact]
    public async Task Status_FollowsTheLifecycleOfAFile()
    {
        var file = Write("a.txt", "x");
        var item = await _manager.AddAsync(file);

        async Task<ItemState> StateAsync() => (await _manager.GetStatusAsync()).Single().State;

        Assert.Equal(ItemState.NotProtected, await StateAsync());

        await _manager.ProtectAsync(item.Id, _session);
        Assert.Equal(ItemState.Readable, await StateAsync());

        await _manager.LockAsync(item.Id, _session);
        Assert.Equal(ItemState.Locked, await StateAsync());

        File.Delete(file + ".alk");
        Assert.Equal(ItemState.Missing, await StateAsync());
    }

    [Fact]
    public async Task LockedVault_IsRefusedBeforeAnythingHappens()
    {
        var file = Write("a.txt", "x");
        var item = await _manager.AddAsync(file);
        using var locked = new VaultSession(RandomNumberGenerator.GetBytes(32), _clock, TimeSpan.FromMinutes(30));
        locked.Lock();

        await Assert.ThrowsAsync<InvalidOperationException>(() => _manager.ProtectAsync(item.Id, locked));

        Assert.False(File.Exists(file + ".alk"));
        Assert.Empty(await _store.ListUnlockedAsync());
    }

    [Fact]
    public async Task UnknownItem_Throws()
    {
        await Assert.ThrowsAsync<KeyNotFoundException>(() => _manager.ProtectAsync(999, _session));
    }
}