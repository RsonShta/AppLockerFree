using AppLocker.Core.Files;
using AppLocker.Data.Items;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace AppLocker.Data.Tests;

public sealed class SqliteProtectedItemStoreTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 9, 0, 0, TimeSpan.Zero);

    // Every test gets its own database file in a temp folder. Your real database is never used.
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "AppLockerItemTests-" + Guid.NewGuid().ToString("N"));
    private readonly DbContextOptions<AppLockerDbContext> _options;
    private readonly SqliteProtectedItemStore _store;

    public SqliteProtectedItemStoreTests()
    {
        _options = AppLockerDatabase.CreateOptions(Path.Combine(_folder, "test.db"));
        AppLockerDatabase.Migrate(_options);
        _store = new SqliteProtectedItemStore(_options);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_folder, recursive: true);
        }
        catch (IOException)
        {
            // Not important if Windows still holds a file for a moment.
        }
    }

    [Fact]
    public async Task Add_ThenList_SurvivesAReopen()
    {
        var added = await _store.AddItemAsync(@"C:\Docs\notes.txt", false, Now);

        // A new store object is like closing and reopening the app.
        var items = await new SqliteProtectedItemStore(_options).ListItemsAsync();

        var item = Assert.Single(items);
        Assert.Equal(added.Id, item.Id);
        Assert.Equal(@"C:\Docs\notes.txt", item.Path);
        Assert.False(item.IsFolder);
        Assert.Equal(Now, item.AddedUtc);
    }

    [Fact]
    public async Task Add_SamePathIgnoringCase_ReturnsTheSameItem()
    {
        var first = await _store.AddItemAsync(@"C:\Docs\Notes.txt", false, Now);
        var second = await _store.AddItemAsync(@"c:\docs\NOTES.TXT", false, Now.AddMinutes(1));

        Assert.Equal(first.Id, second.Id);
        Assert.Equal(@"C:\Docs\Notes.txt", second.Path);
        Assert.Single(await _store.ListItemsAsync());
    }

    [Fact]
    public async Task Add_TrailingSeparator_IsTheSameFolder()
    {
        var first = await _store.AddItemAsync(@"C:\Data\", true, Now);
        var second = await _store.AddItemAsync(@"C:\Data", true, Now);

        Assert.Equal(first.Id, second.Id);
        Assert.Equal(@"C:\Data", first.Path);
        Assert.True(first.IsFolder);
    }

    [Fact]
    public async Task Add_BlankPath_Throws()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _store.AddItemAsync("  ", false, Now));
    }

    [Fact]
    public async Task Remove_DeletesTheItemAndItsUnlockedRecords()
    {
        var item = await _store.AddItemAsync(@"C:\Docs", true, Now);
        await _store.MarkUnlockedAsync(new UnlockedFileRecord(@"C:\Docs\a.txt", item.Id, Now));
        await _store.MarkUnlockedAsync(new UnlockedFileRecord(@"C:\Docs\b.txt", item.Id, Now));

        Assert.True(await _store.RemoveItemAsync(item.Id));

        Assert.Empty(await _store.ListItemsAsync());
        Assert.Empty(await _store.ListUnlockedAsync());
        Assert.False(await _store.RemoveItemAsync(item.Id));
    }

    [Fact]
    public async Task MarkUnlocked_ThenMarkLocked_AddsAndRemovesTheRecord()
    {
        var item = await _store.AddItemAsync(@"C:\Docs\notes.txt", false, Now);
        await _store.MarkUnlockedAsync(new UnlockedFileRecord(@"C:\Docs\notes.txt", item.Id, Now));

        var listed = Assert.Single(await _store.ListUnlockedAsync());
        Assert.Equal(@"C:\Docs\notes.txt", listed.PlainPath);
        Assert.Equal(item.Id, listed.ItemId);
        Assert.Equal(Now, listed.UnlockedUtc);

        await _store.MarkLockedAsync(@"c:\docs\NOTES.txt"); // different case, same file

        Assert.Empty(await _store.ListUnlockedAsync());
    }

    [Fact]
    public async Task MarkUnlocked_Twice_UpdatesTheSameRecord()
    {
        var item = await _store.AddItemAsync(@"C:\Docs\notes.txt", false, Now);

        await _store.MarkUnlockedAsync(new UnlockedFileRecord(@"C:\Docs\notes.txt", item.Id, Now));
        await _store.MarkUnlockedAsync(new UnlockedFileRecord(@"C:\Docs\notes.txt", item.Id, Now.AddHours(1)));

        var listed = Assert.Single(await _store.ListUnlockedAsync());
        Assert.Equal(Now.AddHours(1), listed.UnlockedUtc);
    }

    [Fact]
    public async Task MarkUnlocked_ForAnItemThatDoesNotExist_IsRefused()
    {
        await Assert.ThrowsAsync<DbUpdateException>(
            () => _store.MarkUnlockedAsync(new UnlockedFileRecord(@"C:\x.txt", 999, Now)));
    }

    [Fact]
    public async Task MarkLocked_ForAFileThatWasNotRecorded_DoesNothing()
    {
        await _store.MarkLockedAsync(@"C:\nothing.txt");

        Assert.Empty(await _store.ListUnlockedAsync());
    }
}