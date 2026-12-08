namespace AppLocker.Core.Authentication;

/// <summary>What we keep on disk: the vault plus the failed-attempt counter.</summary>
public sealed record CredentialState(VaultRecord Vault, int FailedAttempts, DateTimeOffset? LockedUntil);

/// <summary>Storage for the single credential record. The SQLite version comes in Stage 1C.</summary>
public interface ICredentialStore
{
    Task<CredentialState?> LoadAsync(CancellationToken cancellationToken = default);

    Task SaveAsync(CredentialState state, CancellationToken cancellationToken = default);
}