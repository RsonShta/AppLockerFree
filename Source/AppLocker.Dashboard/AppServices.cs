using AppLocker.Core.Authentication;
using AppLocker.Core.Backup;
using AppLocker.Core.Files;
using AppLocker.Data;
using AppLocker.Data.Authentication;
using AppLocker.Data.Items;

namespace AppLocker.Dashboard;

/// <summary>Builds every service once, at startup. The only place that knows which classes are used.</summary>
public sealed class AppServices
{
    // The vault key is erased from memory after this much idle time.
    private static readonly TimeSpan SessionIdleTimeout = TimeSpan.FromMinutes(10);

    private AppServices(
        string databasePath,
        IPasswordService passwords,
        IAuthenticationService authentication,
        ICredentialStore credentialStore,
        IVaultBackupService backup,
        IProtectedItemStore itemStore)
    {
        DatabasePath = databasePath;
        Passwords = passwords;
        Authentication = authentication;
        CredentialStore = credentialStore;
        Backup = backup;
        ItemStore = itemStore;
    }

    public string DatabasePath { get; }

    public IPasswordService Passwords { get; }

    public IAuthenticationService Authentication { get; }

    public ICredentialStore CredentialStore { get; }

    public IVaultBackupService Backup { get; }

    public IProtectedItemStore ItemStore { get; }

    public static AppServices Create()
    {
        var databasePath = AppLockerDatabase.DefaultDatabasePath();

#if DEBUG
        // For testing only. A Debug build can use a throwaway database, so your real vault is never touched.
        var testPath = Environment.GetEnvironmentVariable("APPLOCKER_DB_PATH");
        if (!string.IsNullOrWhiteSpace(testPath))
        {
            databasePath = testPath;
        }
#endif

        var options = AppLockerDatabase.CreateOptions(databasePath);
        AppLockerDatabase.Migrate(options);

        var time = TimeProvider.System;
        var passwords = new PasswordService();
        var credentialStore = new SqliteCredentialStore(options);
        var authentication = new AuthenticationService(passwords, credentialStore, time, SessionIdleTimeout);

        return new AppServices(
            databasePath,
            passwords,
            authentication,
            credentialStore,
            new VaultBackupService(time),
            new SqliteProtectedItemStore(options));
    }
}