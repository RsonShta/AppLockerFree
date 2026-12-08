using AppLocker.Core.Authentication;
using Microsoft.EntityFrameworkCore;

namespace AppLocker.Data.Authentication;

public sealed class SqliteCredentialStore(DbContextOptions<AppLockerDbContext> options) : ICredentialStore
{
    public async Task<CredentialState?> LoadAsync(CancellationToken cancellationToken = default)
    {
        await using var db = new AppLockerDbContext(options);

        var row = await db.Credentials
            .AsNoTracking()
            .SingleOrDefaultAsync(c => c.Id == UserCredential.SingleRowId, cancellationToken);

        return row is null ? null : ToState(row);
    }

    public async Task SaveAsync(CredentialState state, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);

        await using var db = new AppLockerDbContext(options);

        var row = await db.Credentials
            .SingleOrDefaultAsync(c => c.Id == UserCredential.SingleRowId, cancellationToken);

        if (row is null)
        {
            row = new UserCredential();
            db.Credentials.Add(row);
        }

        row.Version = state.Vault.Version;
        row.PasswordSalt = state.Vault.PasswordSalt;
        row.Argon2MemoryKiB = state.Vault.Argon2MemoryKiB;
        row.Argon2Iterations = state.Vault.Argon2Iterations;
        row.Argon2Parallelism = state.Vault.Argon2Parallelism;
        row.PasswordWrappedKey = state.Vault.PasswordWrappedKey;
        row.RecoveryWrappedKey = state.Vault.RecoveryWrappedKey;
        row.FailedAttempts = state.FailedAttempts;
        row.LockedUntil = state.LockedUntil;

        // One SaveChanges is one SQLite transaction: it fully saves or not at all.
        await db.SaveChangesAsync(cancellationToken);
    }

    private static CredentialState ToState(UserCredential row)
    {
        var vault = new VaultRecord(
            row.Version,
            row.PasswordSalt,
            row.Argon2MemoryKiB,
            row.Argon2Iterations,
            row.Argon2Parallelism,
            row.PasswordWrappedKey,
            row.RecoveryWrappedKey);

        return new CredentialState(vault, row.FailedAttempts, row.LockedUntil);
    }
}