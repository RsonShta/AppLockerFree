namespace AppLocker.Data.Authentication;

/// <summary>
/// The one and only credential row. Only wrapped (encrypted) keys are stored here,
/// never a password and never a plain key.
/// </summary>
public class UserCredential
{
    public const int SingleRowId = 1;

    public int Id { get; set; } = SingleRowId;

    public int Version { get; set; }

    public byte[] PasswordSalt { get; set; } = [];

    public int Argon2MemoryKiB { get; set; }

    public int Argon2Iterations { get; set; }

    public int Argon2Parallelism { get; set; }

    public byte[] PasswordWrappedKey { get; set; } = [];

    public byte[] RecoveryWrappedKey { get; set; } = [];

    public int FailedAttempts { get; set; }

    public DateTimeOffset? LockedUntil { get; set; }
}