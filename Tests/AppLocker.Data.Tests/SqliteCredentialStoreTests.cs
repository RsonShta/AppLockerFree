using AppLocker.Core.Authentication;
using AppLocker.Data.Authentication;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace AppLocker.Data.Tests;

public sealed class SqliteCredentialStoreTests : IDisposable
{
    private const string Password = "correct horse battery staple";

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "AppLockerTests-" + Guid.NewGuid().ToString("N"));
    private readonly DbContextOptions<AppLockerDbContext> _options;
    private readonly SqliteCredentialStore _store;

    public SqliteCredentialStoreTests()
    {
        // Every test gets its own database file in a temp folder. Your real database is never used.
        _options = AppLockerDatabase.CreateOptions(Path.Combine(_folder, "test.db"));
        AppLockerDatabase.Migrate(_options);
        _store = new SqliteCredentialStore(_options);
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

    private AuthenticationService NewService() =>
        new(new PasswordService(), new SqliteCredentialStore(_options), TimeProvider.System, TimeSpan.FromMinutes(5));

    [Fact]
    public async Task Load_WhenNothingSaved_ReturnsNull()
    {
        Assert.Null(await _store.LoadAsync());
    }

    [Fact]
    public async Task SaveThenLoad_KeepsVaultIntact_AndStillUnlocks()
    {
        var passwords = new PasswordService();
        var created = passwords.CreateVault(Password);

        await _store.SaveAsync(new CredentialState(created.Vault, 0, null));
        var loaded = await new SqliteCredentialStore(_options).LoadAsync();

        Assert.NotNull(loaded);
        Assert.Equal(created.Vault.PasswordSalt, loaded!.Vault.PasswordSalt);
        Assert.Equal(created.Vault.PasswordWrappedKey, loaded.Vault.PasswordWrappedKey);
        Assert.Equal(created.Vault.RecoveryWrappedKey, loaded.Vault.RecoveryWrappedKey);

        var byPassword = passwords.TryUnlock(loaded.Vault, Password);
        var byRecovery = passwords.TryUnlockWithRecoveryKey(loaded.Vault, created.RecoveryKey);

        Assert.NotNull(byPassword);
        Assert.Equal(byPassword, byRecovery);
    }

    [Fact]
    public async Task Save_Twice_UpdatesTheSameRow()
    {
        var vault = new PasswordService().CreateVault(Password).Vault;
        var until = new DateTimeOffset(2026, 1, 1, 12, 0, 30, TimeSpan.Zero);

        await _store.SaveAsync(new CredentialState(vault, 5, until));
        var first = await _store.LoadAsync();
        Assert.Equal(5, first!.FailedAttempts);
        Assert.Equal(until, first.LockedUntil);

        await _store.SaveAsync(first with { FailedAttempts = 0, LockedUntil = null });
        var second = await _store.LoadAsync();
        Assert.Equal(0, second!.FailedAttempts);
        Assert.Null(second.LockedUntil);

        await using var db = new AppLockerDbContext(_options);
        Assert.Equal(1, await db.Credentials.CountAsync());
    }

    [Fact]
    public async Task Database_RejectsASecondRow()
    {
        await using var db = new AppLockerDbContext(_options);
        db.Credentials.Add(new UserCredential
        {
            Id = 2,
            PasswordSalt = new byte[16],
            PasswordWrappedKey = new byte[60],
            RecoveryWrappedKey = new byte[60]
        });

        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
    }

    [Fact]
    public async Task Login_AndFailedAttemptCounter_SurviveARestart()
    {
        await NewService().SetUpAsync(Password);

        // Each NewService() is like closing and reopening the app.
        await NewService().UnlockAsync("this is a wrong password");
        await NewService().UnlockAsync("this is a wrong password");
        var third = await NewService().UnlockAsync("this is a wrong password");
        Assert.Equal(3, third.FailedAttempts);

        var ok = await NewService().UnlockAsync(Password);
        Assert.Equal(AuthStatus.Success, ok.Status);
        ok.Session!.Dispose();

        // Setup must still refuse to overwrite the saved vault.
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => NewService().SetUpAsync("a different long passphrase 99"));
    }
}