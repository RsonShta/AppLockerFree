using AppLocker.Core.Files;
using Microsoft.EntityFrameworkCore;

namespace AppLocker.Data.Items;

public sealed class SqliteProtectedItemStore(DbContextOptions<AppLockerDbContext> options) : IProtectedItemStore
{
    public async Task<IReadOnlyList<ProtectedItem>> ListItemsAsync(CancellationToken cancellationToken = default)
    {
        await using var db = new AppLockerDbContext(options);

        var rows = await db.ProtectedItems
            .AsNoTracking()
            .OrderBy(i => i.Path)
            .ToListAsync(cancellationToken);

        return rows.Select(ToItem).ToList();
    }

    public async Task<ProtectedItem> AddItemAsync(
        string path, bool isFolder, DateTimeOffset addedUtc, CancellationToken cancellationToken = default)
    {
        var normalized = Normalize(path);

        await using var db = new AppLockerDbContext(options);

        var existing = await FindByPathAsync(db, normalized, cancellationToken);
        if (existing is not null)
        {
            return ToItem(existing);
        }

        var row = new ProtectedItemRow { Path = normalized, IsFolder = isFolder, AddedUtc = addedUtc };
        db.ProtectedItems.Add(row);

        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // The same path was added at the same moment. Use that one.
            await using var retry = new AppLockerDbContext(options);
            var winner = await FindByPathAsync(retry, normalized, cancellationToken);
            if (winner is null)
            {
                throw;
            }

            return ToItem(winner);
        }

        return ToItem(row);
    }

    public async Task<bool> RemoveItemAsync(int itemId, CancellationToken cancellationToken = default)
    {
        await using var db = new AppLockerDbContext(options);
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);

        await db.UnlockedFiles.Where(u => u.ItemId == itemId).ExecuteDeleteAsync(cancellationToken);
        var removed = await db.ProtectedItems.Where(i => i.Id == itemId).ExecuteDeleteAsync(cancellationToken);

        await transaction.CommitAsync(cancellationToken);
        return removed > 0;
    }

    public async Task<IReadOnlyList<UnlockedFileRecord>> ListUnlockedAsync(CancellationToken cancellationToken = default)
    {
        await using var db = new AppLockerDbContext(options);

        var rows = await db.UnlockedFiles
            .AsNoTracking()
            .OrderBy(u => u.PlainPath)
            .ToListAsync(cancellationToken);

        return rows.Select(r => new UnlockedFileRecord(r.PlainPath, r.ItemId, r.UnlockedUtc)).ToList();
    }

    public async Task MarkUnlockedAsync(UnlockedFileRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        var normalized = Normalize(record.PlainPath);

        await using var db = new AppLockerDbContext(options);

        var row = await db.UnlockedFiles.SingleOrDefaultAsync(u => u.PlainPath == normalized, cancellationToken);
        if (row is null)
        {
            row = new UnlockedFileRow { PlainPath = normalized };
            db.UnlockedFiles.Add(row);
        }

        row.ItemId = record.ItemId;
        row.UnlockedUtc = record.UnlockedUtc;

        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task MarkLockedAsync(string plainPath, CancellationToken cancellationToken = default)
    {
        var normalized = Normalize(plainPath);

        await using var db = new AppLockerDbContext(options);

        await db.UnlockedFiles.Where(u => u.PlainPath == normalized).ExecuteDeleteAsync(cancellationToken);
    }

    private static Task<ProtectedItemRow?> FindByPathAsync(AppLockerDbContext db, string normalizedPath, CancellationToken cancellationToken) =>
        db.ProtectedItems.AsNoTracking().SingleOrDefaultAsync(i => i.Path == normalizedPath, cancellationToken);

    private static string Normalize(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    private static ProtectedItem ToItem(ProtectedItemRow row) =>
        new(row.Id, row.Path, row.IsFolder, row.AddedUtc);
}