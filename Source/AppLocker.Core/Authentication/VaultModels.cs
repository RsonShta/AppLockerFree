namespace AppLocker.Core.Authentication;

/// <summary>
/// Everything that is safe to store on disk. No password and no plain key is inside.
/// </summary>
public sealed record VaultRecord(
    int Version,
    byte[] PasswordSalt,
    int Argon2MemoryKiB,
    int Argon2Iterations,
    int Argon2Parallelism,
    byte[] PasswordWrappedKey,
    byte[] RecoveryWrappedKey);

/// <summary>
/// RecoveryKey is shown to the user once. It is never stored.
/// </summary>
public sealed record VaultCreationResult(VaultRecord Vault, string RecoveryKey);