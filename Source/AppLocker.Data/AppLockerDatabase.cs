using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace AppLocker.Data;

public static class AppLockerDatabase
{
    /// <summary>%LocalAppData%\AppLocker\applocker.db</summary>
    public static string DefaultDatabasePath()
    {
        var folder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AppLocker");

        return Path.Combine(folder, "applocker.db");
    }

    public static DbContextOptions<AppLockerDbContext> CreateOptions(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);

        var directory = Path.GetDirectoryName(Path.GetFullPath(databasePath));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false, // no hidden open connections keeping the file locked
            ForeignKeys = true // the database refuses records that point to a missing item
            
        }.ToString();

        return new DbContextOptionsBuilder<AppLockerDbContext>()
            .UseSqlite(connectionString)
            .Options;
    }

    /// <summary>Creates the database or brings it up to date.</summary>
    public static void Migrate(DbContextOptions<AppLockerDbContext> options)
    {
        using var db = new AppLockerDbContext(options);
        db.Database.Migrate();
    }
}