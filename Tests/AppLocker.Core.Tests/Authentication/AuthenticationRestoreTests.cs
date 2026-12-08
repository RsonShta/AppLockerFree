using AppLocker.Core.Authentication;
using AppLocker.Core.Backup;
using Xunit;

namespace AppLocker.Core.Tests.Authentication;

public class AuthenticationRestoreTests
{
    private const string Password = "correct horse battery staple";

    private static AuthenticationService NewService(ICredentialStore store) =>
        new(new PasswordService(), store, new ManualTimeProvider(), TimeSpan.FromMinutes(5));

    [Fact]
    public async Task LostDatabase_CanBeRestoredFromBackup()
    {
        var oldStore = new InMemoryCredentialStore();
        var recoveryKey = await NewService(oldStore).SetUpAsync(Password);

        var backup = new VaultBackupService(TimeProvider.System);
        var json = backup.ToJson(oldStore.State!.Vault);

        // A new empty store is like a fresh install after the database was deleted.
        var newStore = new InMemoryCredentialStore();
        var service = NewService(newStore);
        await service.RestoreAsync(backup.FromJson(json));

        Assert.Equal(0, newStore.State!.FailedAttempts);

        var byPassword = await service.UnlockAsync(Password);
        Assert.Equal(AuthStatus.Success, byPassword.Status);
        byPassword.Session!.Dispose();

        var byRecovery = await service.UnlockWithRecoveryKeyAsync(recoveryKey);
        Assert.Equal(AuthStatus.Success, byRecovery.Status);
        byRecovery.Session!.Dispose();
    }

    [Fact]
    public async Task Restore_RefusesToReplaceAnExistingVault()
    {
        var store = new InMemoryCredentialStore();
        var service = NewService(store);
        await service.SetUpAsync(Password);
        var before = store.State!.Vault;

        var other = new PasswordService().CreateVault("another very long passphrase 42").Vault;

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.RestoreAsync(other));
        Assert.Same(before, store.State.Vault);
    }
}